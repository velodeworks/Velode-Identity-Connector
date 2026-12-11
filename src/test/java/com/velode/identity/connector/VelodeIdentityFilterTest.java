package com.velode.identity.connector;

import com.velode.identity.connector.ConnectionManager.Connection;
import com.velode.identity.connector.VelodeIdentity.Browser;
import com.velode.identity.connector.VelodeIdentity.IdentitySession;
import com.velode.identity.connector.VelodeIdentity.IdentityUser;
import com.velode.identity.connector.VelodeIdentity.LoginFlow;
import com.velode.identity.connector.VelodeIdentity.LoginOptions;
import com.velode.identity.connector.VelodeIdentity.LoginStep;
import com.velode.identity.connector.VelodeIdentity.Renewal;
import com.velode.identity.connector.VelodeIdentity.OAuthStart;
import com.velode.identity.connector.VelodeIdentity.SecurityKey;
import com.velode.identity.connector.VelodeIdentity.SharedSignIn;
import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import net.minidev.json.parser.JSONParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Pins the browser-facing protections of the connector's own addresses: where users are sent after a sign-in and
 * a sign-out, never to Identity, what the cookies allow and what the JSON steps accept and pass on. Identity is
 * replaced by a stand-in that records the steps it is asked for and finishes the provider sign-ins it starts.
 */
class VelodeIdentityFilterTest {

    private static final String APP_ORIGIN = "https://lista.velode.io";
    private static final String BROWSER_ADDRESS = "198.51.100.7";
    private static final String USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
    private static final String FLOW_COOKIE = "velode_identity_flow";
    private static final String SETUP_COOKIE = "velode_identity_authenticator_setup";
    private static final String SESSION_TOKEN = "session-token";
    private static final String REFRESH_TOKEN = "refresh-token";
    private static final Duration SESSION_LIFETIME = Duration.ofHours(8);
    private static final LoginFlow FLOW = new LoginFlow(UUID.fromString("0f6d3c52-3b7e-4a51-9a59-6a2f1c3b8d10"),
        "F".repeat(43));
    private static final String AUTHORIZATION_URL = "https://accounts.google.com/o/oauth2/v2/auth?state=s";
    /** The flow a passkey sign-in starts, apart from the one of an email or provider sign-in. */
    private static final LoginFlow PASSKEY_FLOW = new LoginFlow(UUID.fromString("7c9e6679-7425-40de-944b-e07fc1f90ae7"),
        "P".repeat(43));
    /** What a browser signs, as the JSON text Identity writes it. */
    private static final String KEY_OPTIONS = "{\"challenge\":\"Y2hhbGxlbmdl\",\"timeout\":60000,\"rpId\":\"velode.io\","
        + "\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"AQID\"}],\"userVerification\":\"preferred\"}";
    /** What the browser answers, as the JSON text the page sends. */
    private static final String CREDENTIAL = "{\"id\":\"AQID\",\"rawId\":\"AQID\",\"type\":\"public-key\",\"response\":"
        + "{\"clientDataJSON\":\"e30\",\"authenticatorData\":\"AA\",\"signature\":\"MEUC\"},\"clientExtensionResults\":{}}";
    private static final String SCRIPT_PATH = "/velode-identity/webauthn.js";
    private static final String SSO_COOKIE = "__Secure-velode_identity_sso";
    private static final String SSO_DOMAIN = "velode.io";
    private static final String SSO_TOKEN = "T".repeat(43);
    private static final Duration SSO_LIFETIME = Duration.ofDays(3);
    private static final UUID KEY_ID = UUID.fromString("3f2b8a54-6c1d-4e7f-9a0b-1c2d3e4f5a6b");
    private static final UUID OTHER_KEY_ID = UUID.fromString("9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a");
    private static final UUID NEW_KEY_ID = UUID.fromString("5a4b3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d");
    private static final Instant KEY_CREATED = Instant.parse("2026-11-02T09:30:00Z");
    private static final Instant KEY_USED = Instant.parse("2026-12-01T18:45:10Z");
    private static final Instant OLD_KEY_CREATED = Instant.parse("2025-03-14T12:00:00Z");
    /** What a browser creates a key from, as Identity writes it. */
    private static final String REGISTRATION_OPTIONS = "{\"rp\":{\"id\":\"velode.io\",\"name\":\"Velode\"},"
        + "\"user\":{\"id\":\"dXNlcg\",\"name\":\"user@velode.io\",\"displayName\":\"user@velode.io\"},"
        + "\"challenge\":\"Y2hhbGxlbmdl\",\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7}],"
        + "\"excludeCredentials\":[{\"type\":\"public-key\",\"id\":\"AQID\"}]}";
    /** The key a browser created, as the script sends it. */
    private static final String NEW_CREDENTIAL = "{\"id\":\"CgsM\",\"rawId\":\"CgsM\",\"type\":\"public-key\",\"response\":"
        + "{\"clientDataJSON\":\"e30\",\"attestationObject\":\"o2NmbXQ\",\"transports\":[\"usb\"]}}";

    private final StubIdentity identity = new StubIdentity();
    private final VelodeIdentityFilter filter = new VelodeIdentityFilter(identity, APP_ORIGIN, "/sign-in", "/");
    /** The same application, sharing its sign-in under the domain it is served under. */
    private final VelodeIdentityFilter sharing =
        new VelodeIdentityFilter(identity, APP_ORIGIN, "/sign-in", "/", SSO_DOMAIN);

    /**
     * The browser is never sent to Identity, so the addresses that sent it there and received it back are not the
     * connector's any more: whatever asks for them reaches the application, which answers as for any other path.
     */
    @ParameterizedTest
    @CsvSource({
        "GET, '', /velode-identity/login",
        "POST, '', /velode-identity/login",
        "GET, /lista, /velode-identity/login",
        "GET, '', /velode-identity/callback",
        "POST, '', /velode-identity/callback",
        "GET, /lista, /velode-identity/callback"
    })
    void should_LeaveTheFormerSignInAddressesToTheApplication(String method, String contextPath, String path)
        throws Exception {
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletRequest request = new MockHttpServletRequest(method, contextPath + path);
        request.setContextPath(contextPath);
        request.addHeader("Origin", APP_ORIGIN);
        request.setParameter("returnTo", "/projects");
        request.setParameter("velode_identity_state", "state");
        request.setParameter("velode_identity_code", "valid-code");
        request.setCookies(new Cookie("velode_identity_state", "state.L3Byb2plY3Rz"), new Cookie(FLOW_COOKIE, flowCookieValue()));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isSameAs(request);
        assertThat(chain.getResponse()).isSameAs(response);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeader("Location")).isNull();
        assertThat(response.getCookies()).isEmpty();
        assertThat(response.getHeaderNames()).isEmpty();
        assertThat(identity.steps).isEmpty();
        assertThat(identity.oauthStarts).isEmpty();
        assertThat(identity.oauthCallbacks).isEmpty();
    }

    /** A renewed session goes in the browser before the application answers, which it reaches as usual. */
    @Test
    void should_KeepTheRenewedSessionInTheBrowser_when_ItsAccessTokenIsAboutToExpire() throws Exception {
        identity.renewal = new Renewal(StubIdentity.session(), false);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/projects");
        request.setCookies(sessionCookie(), new Cookie(VelodeIdentity.REFRESH_COOKIE, "old-refresh-token"));
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isSameAs(request);
        assertThat(identity.renewed).containsExactly(SESSION_TOKEN);
        int lifetime = (int) SESSION_LIFETIME.toSeconds();
        for (Cookie kept : List.of(response.getCookie(VelodeIdentity.ACCESS_COOKIE),
            response.getCookie(VelodeIdentity.REFRESH_COOKIE))) {
            assertThat(kept.isHttpOnly()).isTrue();
            assertThat(kept.getSecure()).isTrue();
            assertThat(kept.getAttribute("SameSite")).isEqualTo("Lax");
            assertThat(kept.getPath()).isEqualTo("/");
            assertThat(kept.getMaxAge()).isBetween(lifetime - 5, lifetime);
        }
        assertThat(response.getCookie(VelodeIdentity.ACCESS_COOKIE).getValue()).isEqualTo(SESSION_TOKEN);
        assertThat(response.getCookie(VelodeIdentity.REFRESH_COOKIE).getValue()).isEqualTo(REFRESH_TOKEN);
    }

    /** A session Identity no longer renews loses its cookies, so later requests do not ask for it again. */
    @Test
    void should_DropTheSessionsCookies_when_IdentityEndedTheSession() throws Exception {
        identity.renewal = new Renewal(null, true);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/projects");
        request.setCookies(new Cookie(VelodeIdentity.REFRESH_COOKIE, "revoked-refresh-token"));
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isSameAs(request);
        assertThat(response.getCookie(VelodeIdentity.ACCESS_COOKIE).getMaxAge()).isZero();
        assertThat(response.getCookie(VelodeIdentity.REFRESH_COOKIE).getMaxAge()).isZero();
    }

    /** Without Identity's keys nobody can be recognised; the application still gets the request and decides. */
    @Test
    void should_LetTheRequestThrough_when_IdentityCannotBeReachedToRenew() throws Exception {
        identity.renewalOutOfReach = true;
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/projects");
        request.setCookies(sessionCookie());
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isSameAs(request);
        assertThat(response.getCookies()).isEmpty();
    }

    /** A step on the user's account goes to Identity with a renewed access token, not one about to expire. */
    @Test
    void should_RenewTheSessionFirst_when_AnAccountStepIsAsked() throws Exception {
        identity.renewal = new Renewal(StubIdentity.session(), false);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/velode-identity/account/second-factor");
        request.setCookies(sessionCookie());

        MockHttpServletResponse response = send(request);

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(identity.renewed).containsExactly(SESSION_TOKEN);
        assertThat(response.getCookie(VelodeIdentity.REFRESH_COOKIE).getValue()).isEqualTo(REFRESH_TOKEN);
    }

    @Test
    void should_IssueCookiesScriptsCannotReadAndOtherSitesCannotSend() throws Exception {
        Cookie flow = startedFlow("/");
        MockHttpServletResponse signedIn = send(oauthCallback(flow, "done-code"));
        Cookie session = signedIn.getCookie(VelodeIdentity.ACCESS_COOKIE);
        MockHttpServletResponse signedOut = send(signOut());

        for (Cookie cookie : List.of(session, signedIn.getCookie(VelodeIdentity.REFRESH_COOKIE), flow,
            signedIn.getCookie(FLOW_COOKIE), signedOut.getCookie(VelodeIdentity.ACCESS_COOKIE),
            signedOut.getCookie(VelodeIdentity.REFRESH_COOKIE))) {
            assertThat(cookie.isHttpOnly()).as(cookie.getName()).isTrue();
            assertThat(cookie.getSecure()).as(cookie.getName()).isTrue();
            assertThat(cookie.getAttribute("SameSite")).as(cookie.getName()).isEqualTo("Lax");
            assertThat(cookie.getPath()).as(cookie.getName()).isEqualTo("/");
        }
        int lifetime = (int) SESSION_LIFETIME.toSeconds();
        assertThat(session.getMaxAge()).isBetween(lifetime - 5, lifetime);
        assertThat(signedIn.getCookie(VelodeIdentity.REFRESH_COOKIE).getMaxAge()).isBetween(lifetime - 5, lifetime);
        assertThat(signedOut.getCookie(VelodeIdentity.ACCESS_COOKIE).getMaxAge()).isZero();
        assertThat(signedOut.getCookie(VelodeIdentity.REFRESH_COOKIE).getMaxAge()).isZero();
    }

    /** Signing out ends the session at Identity with its refresh token, and drops both tokens here at once. */
    @Test
    void should_EndTheSession_when_UserSignsOut() throws Exception {
        MockHttpServletRequest signOut = signOut();
        signOut.setCookies(new Cookie("another", "value"), new Cookie(VelodeIdentity.ACCESS_COOKIE, SESSION_TOKEN),
            new Cookie(VelodeIdentity.REFRESH_COOKIE, REFRESH_TOKEN));

        MockHttpServletResponse home = send(signOut);

        assertThat(identity.signedOut).containsExactly(REFRESH_TOKEN);
        assertThat(home.getCookie(VelodeIdentity.REFRESH_COOKIE).getMaxAge()).isZero();
        assertThat(home.getStatus()).isEqualTo(303);
        assertThat(home.getHeader("Location")).isEqualTo("/");
        assertThat(home.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(home.getCookie(VelodeIdentity.ACCESS_COOKIE).getMaxAge()).isZero();
    }

    /**
     * A sign-out leaves the browser at the application's signed-out page, home unless another is configured, below
     * the context path the application is served at. It is a 303, so the form's POST becomes a GET of that page.
     */
    @ParameterizedTest
    @CsvSource({
        "/, '', /",
        "/, /lista, /lista/",
        "/signed-out, '', /signed-out",
        "/signed-out, /lista, /lista/signed-out",
        "/account/signed-out, /lista, /lista/account/signed-out"
    })
    void should_LeaveTheBrowserAtTheSignedOutPage_when_UserSignsOut(String signedOutPage, String contextPath, String location)
        throws Exception {
        VelodeIdentityFilter configured = new VelodeIdentityFilter(identity, APP_ORIGIN, "/sign-in", signedOutPage);
        MockHttpServletRequest signOut = signOut();
        signOut.setRequestURI(contextPath + VelodeIdentityFilter.LOGOUT_PATH);
        signOut.setContextPath(contextPath);
        signOut.setCookies(new Cookie(VelodeIdentity.ACCESS_COOKIE, SESSION_TOKEN));
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse signedOut = new MockHttpServletResponse();

        configured.doFilter(signOut, signedOut, chain);

        assertThat(signedOut.getStatus()).isEqualTo(303);
        assertThat(signedOut.getHeader("Location")).isEqualTo(location);
        assertThat(signedOut.getContentAsString()).isEmpty();
        Cookie session = signedOut.getCookie(VelodeIdentity.ACCESS_COOKIE);
        assertThat(session.getValue()).isEmpty();
        assertThat(session.getMaxAge()).isZero();
        assertThat(session.getPath()).isEqualTo(contextPath.isEmpty() ? "/" : contextPath);
        assertThat(identity.signedOut).containsExactly(SESSION_TOKEN);
        assertThat(chain.getRequest()).isNull();
    }

    /** Without a session there is nothing to end at Identity; the browser still lands on the signed-out page. */
    @Test
    void should_LeaveTheBrowserAtTheSignedOutPage_when_NobodyWasSignedIn() throws Exception {
        MockHttpServletResponse signedOut = send(signOut());

        assertThat(signedOut.getStatus()).isEqualTo(303);
        assertThat(signedOut.getHeader("Location")).isEqualTo("/");
        assertThat(signedOut.getCookie(VelodeIdentity.ACCESS_COOKIE).getMaxAge()).isZero();
        assertThat(identity.signedOut).isEmpty();
    }

    @Test
    void should_SignOutHere_when_IdentityCannotBeReached() throws Exception {
        VelodeIdentityFilter configured = new VelodeIdentityFilter(identity, APP_ORIGIN, "/sign-in", "/signed-out");
        MockHttpServletRequest signOut = signOut();
        signOut.setCookies(new Cookie(VelodeIdentity.ACCESS_COOKIE, "unreachable-token"));
        MockHttpServletResponse signedOut = new MockHttpServletResponse();

        configured.doFilter(signOut, signedOut, new MockFilterChain());

        assertThat(signedOut.getStatus()).isEqualTo(303);
        assertThat(signedOut.getHeader("Location")).isEqualTo("/signed-out");
        assertThat(signedOut.getCookie(VelodeIdentity.ACCESS_COOKIE).getMaxAge()).isZero();
        assertThat(signedOut.getCookie(VelodeIdentity.REFRESH_COOKIE).getMaxAge()).isZero();
        assertThat(identity.signedOut).isEmpty();
    }

    /**
     * Another site can make a browser follow a link with the session cookie, and a browser without Fetch Metadata
     * does not say that it did.
     */
    @Test
    void should_KeepTheSession_when_SignOutIsALinkOrDoesNotSayWhereItCameFrom() throws Exception {
        MockHttpServletRequest link = new MockHttpServletRequest("GET", VelodeIdentityFilter.LOGOUT_PATH);
        link.setCookies(new Cookie(VelodeIdentity.ACCESS_COOKIE, SESSION_TOKEN));
        MockHttpServletResponse notAllowed = send(link);

        assertThat(notAllowed.getStatus()).isEqualTo(405);
        assertThat(notAllowed.getHeader("Allow")).isEqualTo("POST");
        assertThat(notAllowed.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();

        MockHttpServletRequest unexplained = new MockHttpServletRequest("POST", VelodeIdentityFilter.LOGOUT_PATH);
        unexplained.setCookies(new Cookie(VelodeIdentity.ACCESS_COOKIE, SESSION_TOKEN));
        MockHttpServletResponse refused = send(unexplained);

        assertThat(refused.getStatus()).isEqualTo(403);
        assertThat(refused.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();
        assertThat(identity.signedOut).isEmpty();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "GET  | start      | application/json | {}                 | 405 | METHOD_NOT_ALLOWED",
        "POST | options    | application/json | {}                 | 405 | METHOD_NOT_ALLOWED",
        "POST | start      | text/plain       | {}                 | 415 | JSON_REQUIRED",
        "POST | start      |                  | {}                 | 415 | JSON_REQUIRED",
        "POST | start      | application/json | email=user@velode.io | 400 | INVALID_REQUEST",
        "POST | start      | application/json | [\"user@velode.io\"] | 400 | INVALID_REQUEST",
        "POST | code       | application/json | {\"code\":\"1\"}   | 400 | NO_FLOW",
        "POST | totp       | application/json | {\"code\":\"1\"}   | 400 | NO_FLOW",
        "GET  | oauth-start | application/json | {}                | 405 | METHOD_NOT_ALLOWED",
        "POST | oauth-start | text/plain      | {}                 | 415 | JSON_REQUIRED",
        "POST | oauth-start | application/json | provider=google   | 400 | INVALID_REQUEST",
        "GET  | security-key-options | application/json | {}       | 405 | METHOD_NOT_ALLOWED",
        "GET  | security-key | application/json | {}               | 405 | METHOD_NOT_ALLOWED",
        "GET  | passkey-options | application/json | {}            | 405 | METHOD_NOT_ALLOWED",
        "GET  | passkey    | application/json | {}                 | 405 | METHOD_NOT_ALLOWED",
        "PUT  | passkey-options | application/json | {}            | 405 | METHOD_NOT_ALLOWED",
        "POST | security-key-options | text/plain | {}             | 415 | JSON_REQUIRED",
        "POST | security-key | text/plain     | {\"credential\":\"{}\"} | 415 | JSON_REQUIRED",
        "POST | passkey-options |             | {}                 | 415 | JSON_REQUIRED",
        "POST | passkey    | application/x-www-form-urlencoded | credential=1 | 415 | JSON_REQUIRED",
        "POST | security-key-options | application/json | [] | 400 | INVALID_REQUEST",
        "POST | security-key | application/json | credential=1     | 400 | INVALID_REQUEST",
        "POST | passkey-options | application/json | []            | 400 | INVALID_REQUEST",
        "POST | passkey    | application/json | [\"credential\"]   | 400 | INVALID_REQUEST",
        "POST | security-key-options | application/json | {}       | 400 | NO_FLOW",
        "POST | security-key | application/json | {\"credential\":\"{}\"} | 400 | NO_FLOW",
        "POST | passkey    | application/json | {\"credential\":\"{}\"} | 400 | NO_FLOW",
        "POST | security-keys | application/json | {}              | 404 | NOT_FOUND",
        "POST | passkey-option | application/json | {}             | 404 | NOT_FOUND",
        "POST | passkey/options | application/json | {}            | 404 | NOT_FOUND",
        "POST | webauthn.js | application/json | {}                | 404 | NOT_FOUND",
        "POST | ../login   | application/json | {}                 | 404 | NOT_FOUND",
        "POST | session    | application/json | {}                 | 404 | NOT_FOUND"
    })
    void should_RefuseFlowRequestsThatAreNotItsOwnJsonSteps(
        String method, String step, String contentType, String body, int status, String error
    ) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/velode-identity/flow/" + step);
        request.setContentType(contentType);
        request.setContent(body.getBytes(StandardCharsets.UTF_8));

        MockHttpServletResponse refused = send(request);

        assertThat(refused.getStatus()).isEqualTo(status);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"" + error + "\"}");
        assertThat(refused.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(refused.getCookie(FLOW_COOKIE)).isNull();
        assertThat(identity.steps).isEmpty();
    }

    /**
     * Each step of the page's sign-in tells Identity which browser it serves, by the request's address and its
     * {@code User-Agent} header, and passes on what the page sent with it: the Turnstile token of the steps that take
     * one, the authenticator code's among them.
     */
    @Test
    void should_PassTheBrowserAndThePagesTurnstileTokenToEveryStep() throws Exception {
        String browser = BROWSER_ADDRESS + " " + USER_AGENT;
        Cookie flow = new Cookie(FLOW_COOKIE, FLOW.id() + "." + FLOW.secret());

        send(flowStep("start", "{\"email\":\"user@velode.io\",\"turnstileToken\":\"start-token\"}", null));
        send(flowStep("resend", "{\"turnstileToken\":\"resend-token\"}", flow));
        send(flowStep("code", "{\"code\":\"12345678\",\"turnstileToken\":\"ignored-token\"}", flow));
        MockHttpServletResponse done = send(flowStep("totp", "{\"code\":\"123456\",\"turnstileToken\":\"totp-token\"}", flow));
        send(flowStep("totp", "{\"code\":\"123456\"}", flow));
        send(flowStep("totp", "{\"code\":\"123456\",\"turnstileToken\":7}", flow));

        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(identity.steps).containsExactly(
            "start user@velode.io " + browser + " start-token",
            "resend " + FLOW.id() + " " + browser + " resend-token",
            "code " + FLOW.id() + " 12345678 " + browser,
            "totp " + FLOW.id() + " 123456 " + browser + " totp-token",
            "totp " + FLOW.id() + " 123456 " + browser + " null",
            "totp " + FLOW.id() + " 123456 " + browser + " null");
    }

    /** A browser that sends no {@code User-Agent} is described by its address alone. */
    @Test
    void should_DescribeTheBrowserByItsAddressAlone_when_ItNamesNoUserAgent() throws Exception {
        MockHttpServletRequest start = new MockHttpServletRequest("POST", "/velode-identity/flow/start");
        start.setContentType("application/json");
        start.setContent("{\"email\":\"user@velode.io\"}".getBytes(StandardCharsets.UTF_8));
        start.setRemoteAddr(BROWSER_ADDRESS);

        send(start);

        assertThat(identity.steps).containsExactly("start user@velode.io " + BROWSER_ADDRESS + " null null");
    }

    /**
     * The page learns the site key with the action of each token it may have to solve: the one that starts a sign-in
     * and the one Identity asks for after wrong second-factor codes. Either may be absent, and neither means anything
     * without the site key.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "NULL", value = {
        "NULL     | NULL           | NULL                   | {\"providers\":[\"google\"],\"passkeys\":false}",
        "site-key | identity_start | NULL                   | {\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"providers\":[\"google\"],\"passkeys\":false}",
        "site-key | identity_start | identity_second_factor | {\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"secondFactorTurnstileAction\":\"identity_second_factor\",\"providers\":[\"google\"],\"passkeys\":false}",
        "site-key | NULL           | identity_second_factor | {\"turnstileSiteKey\":\"site-key\",\"secondFactorTurnstileAction\":\"identity_second_factor\",\"providers\":[\"google\"],\"passkeys\":false}",
        "site-key | NULL           | NULL                   | {\"turnstileSiteKey\":\"site-key\",\"providers\":[\"google\"],\"passkeys\":false}",
        "NULL     | identity_start | identity_second_factor | {\"providers\":[\"google\"],\"passkeys\":false}"
    })
    void should_TellThePageWhichTurnstileTokensItMayHaveToSolve(
        String siteKey, String action, String secondFactorAction, String answer
    ) throws Exception {
        identity.options = new LoginOptions(siteKey, action, secondFactorAction, List.of("google"), false);

        MockHttpServletResponse options = send(new MockHttpServletRequest("GET", "/velode-identity/flow/options"));

        assertThat(options.getStatus()).isEqualTo(200);
        assertThat(options.getContentAsString()).isEqualTo(answer);
        assertThat(options.getHeader("Cache-Control")).isEqualTo("no-store");
    }

    /** The page always learns whether it may offer a passkey sign-in, as a JSON boolean and whatever else it is told. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "NULL", value = {
        "NULL     | true  | {\"providers\":[],\"passkeys\":true}",
        "NULL     | false | {\"providers\":[],\"passkeys\":false}",
        "site-key | true  | {\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"providers\":[],\"passkeys\":true}",
        "site-key | false | {\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"providers\":[],\"passkeys\":false}"
    })
    void should_AlwaysTellThePageWhetherItMayOfferPasskeys(String siteKey, boolean passkeys, String answer)
        throws Exception {
        identity.options = new LoginOptions(siteKey, "identity_start", null, null, passkeys);

        MockHttpServletResponse options = send(new MockHttpServletRequest("GET", "/velode-identity/flow/options"));

        assertThat(options.getStatus()).isEqualTo(200);
        assertThat(options.getContentAsString()).isEqualTo(answer);
        assertThat(json(options)).containsEntry("passkeys", passkeys);
        assertThat(options.getCookies()).isEmpty();
    }

    @Test
    void should_AnswerNotConnected_when_IdentityHasNoOptionsToGiveYet() throws Exception {
        identity.options = null;

        MockHttpServletResponse options = send(new MockHttpServletRequest("GET", "/velode-identity/flow/options"));

        assertThat(options.getStatus()).isEqualTo(503);
        assertThat(options.getContentAsString()).isEqualTo("{\"error\":\"NOT_CONNECTED\"}");
    }

    /**
     * Starting a setup keeps its id and key in an HttpOnly cookie and shows the page the QR code; confirming takes
     * them from that cookie, sends the two codes and ends the cookie once Identity accepts them.
     */
    @Test
    void should_KeepTheSetupInACookieAndConfirmItWithBothCodes() throws Exception {
        MockHttpServletRequest start = accountRequest("POST", "authenticator/setup", "{}");

        MockHttpServletResponse started = send(start);

        assertThat(started.getStatus()).isEqualTo(200);
        assertThat(started.getContentAsString()).contains("\"qrDataUri\":\"data:image/png;base64,AA==\"");
        jakarta.servlet.http.Cookie setupCookie = started.getCookie(SETUP_COOKIE);
        assertThat(setupCookie.getValue()).isEqualTo(StubIdentity.SETUP_ID + "." + StubIdentity.MANUAL_KEY);
        assertThat(setupCookie.isHttpOnly()).isTrue();
        assertThat(setupCookie.getSecure()).isTrue();

        MockHttpServletRequest confirm = accountRequest("POST", "authenticator/confirm",
            "{\"emailCode\":\"87654321\",\"code\":\"123456\"}");
        confirm.setCookies(new jakarta.servlet.http.Cookie(VelodeIdentity.ACCESS_COOKIE, SESSION_TOKEN), setupCookie);
        MockHttpServletResponse confirmed = send(confirm);

        assertThat(confirmed.getStatus()).isEqualTo(200);
        assertThat(confirmed.getContentAsString()).isEqualTo("{\"authenticator\":true,\"securityKeys\":false}");
        assertThat(confirmed.getCookie(SETUP_COOKIE).getMaxAge()).isZero();
        assertThat(identity.confirmed).containsExactly(StubIdentity.SETUP_ID + " 87654321 123456");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "POST | second-factor         | application/json | {}  |                     | 405 | METHOD_NOT_ALLOWED",
        "GET  | authenticator/setup   | application/json | {}  |                     | 405 | METHOD_NOT_ALLOWED",
        "POST | authenticator/setup   | text/plain       | {}  |                     | 415 | JSON_REQUIRED",
        "POST | authenticator/setup   | application/json | {}  | https://evil.example | 403 | CROSS_ORIGIN",
        "POST | authenticator/confirm | application/json | {}  |                     | 400 | NO_SETUP",
        "POST | authenticator/other   | application/json | {}  |                     | 404 | NOT_FOUND"
    })
    void should_RefuseAccountRequestsThatAreNotItsOwnJsonSteps(
        String method, String step, String contentType, String body, String origin, int status, String error
    ) throws Exception {
        MockHttpServletRequest request = accountRequest(method, step, body);
        request.setContentType(contentType);
        if (origin != null) {
            request.addHeader("Origin", origin);
        }

        MockHttpServletResponse refused = send(request);

        assertThat(refused.getStatus()).isEqualTo(status);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"" + error + "\"}");
        assertThat(identity.confirmed).isEmpty();
    }

    /** Identity's refusals keep their meaning for the page: a wrong code is the user's to fix, an ended session is not. */
    @Test
    void should_AnswerIdentitysRefusalsWithTheirStatus() throws Exception {
        MockHttpServletRequest signedOut = new MockHttpServletRequest("GET", "/velode-identity/account/second-factor");
        assertThat(send(signedOut).getStatus()).isEqualTo(401);

        MockHttpServletRequest wrong = accountRequest("POST", "authenticator/disable", "{\"code\":\"000000\"}");
        MockHttpServletResponse refused = send(wrong);
        assertThat(refused.getStatus()).isEqualTo(400);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"INVALID_CODE\"}");
    }

    private static MockHttpServletRequest accountRequest(String method, String step, String body) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/velode-identity/account/" + step);
        request.setContentType("application/json");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        request.setCookies(new jakarta.servlet.http.Cookie(VelodeIdentity.ACCESS_COOKIE, SESSION_TOKEN));
        return request;
    }

    @Test
    void should_RefuseBodiesLargerThanEightKilobytes() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/velode-identity/flow/start");
        request.setContentType("application/json");
        request.setContent(("{\"email\":\"" + "a".repeat(8192) + "\"}").getBytes(StandardCharsets.UTF_8));

        MockHttpServletResponse refused = send(request);

        assertThat(refused.getStatus()).isEqualTo(400);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"INVALID_REQUEST\"}");
    }

    @Test
    void should_IgnoreFlowCookie_when_ItIsNotAFlowTheConnectorIssued() throws Exception {
        for (String value : List.of("", "no-separator", "not-a-uuid.secret", ".secret")) {
            MockHttpServletRequest request = new MockHttpServletRequest("POST", "/velode-identity/flow/code");
            request.setContentType("application/json");
            request.setContent("{\"code\":\"12345678\"}".getBytes(StandardCharsets.UTF_8));
            request.setCookies(new Cookie(FLOW_COOKIE, value));

            assertThat(send(request).getContentAsString()).as(value).isEqualTo("{\"error\":\"NO_FLOW\"}");

            for (String step : List.of("security-key-options", "security-key", "passkey")) {
                MockHttpServletResponse refused = send(
                    flowStep(step, "{\"credential\":" + quoted(CREDENTIAL) + "}", new Cookie(FLOW_COOKIE, value)));

                assertThat(refused.getStatus()).as(step + " " + value).isEqualTo(400);
                assertThat(refused.getContentAsString()).as(step + " " + value).isEqualTo("{\"error\":\"NO_FLOW\"}");
                assertThat(refused.getCookies()).as(step + " " + value).isEmpty();
            }
        }
        assertThat(identity.steps).isEmpty();
    }

    @Test
    void should_PassOtherRequestsToTheApplication() throws Exception {
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/velode-identity/loginx");

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isSameAs(request);
    }

    @Test
    void should_KeepSecretsOutOfLogs() {
        String key = "K".repeat(43);
        String secret = "S".repeat(43);
        IdentityUser user = new IdentityUser(UUID.randomUUID(), "user@velode.io");

        assertThat(new Connection(key, secret, "lista", Instant.EPOCH).toString())
            .doesNotContain(key, secret).contains("lista");
        assertThat(new LoginFlow(UUID.randomUUID(), secret).toString()).doesNotContain(secret);
        assertThat(new IdentitySession(user, SESSION_TOKEN, Instant.EPOCH, REFRESH_TOKEN, Instant.EPOCH, Instant.EPOCH)
            .toString()).doesNotContain(SESSION_TOKEN, REFRESH_TOKEN);
    }

    /**
     * Starting a provider sign-in is a JSON step like the others; the flow, the provider and where to land stay in
     * the flow cookie, and the page only learns where to send the browser.
     */
    @Test
    void should_StartProviderSignInAndKeepItInTheFlowCookie() throws Exception {
        MockHttpServletRequest start = oauthStart("{\"provider\":\"google\",\"returnTo\":\"/calendar\","
            + "\"turnstileToken\":\"solved-token\"}");
        start.addHeader("Origin", APP_ORIGIN);
        start.addHeader("Sec-Fetch-Site", "same-origin");
        start.addHeader("User-Agent", USER_AGENT);
        start.setRemoteAddr(BROWSER_ADDRESS);

        MockHttpServletResponse started = send(start);

        assertThat(started.getStatus()).isEqualTo(200);
        assertThat(started.getContentAsString()).isEqualTo("{\"next\":\"REDIRECT\",\"url\":\"" + AUTHORIZATION_URL + "\"}");
        assertThat(started.getHeader("Cache-Control")).isEqualTo("no-store");
        Cookie flow = started.getCookie(FLOW_COOKIE);
        assertThat(flow.isHttpOnly()).isTrue();
        assertThat(flow.getSecure()).isTrue();
        assertThat(flow.getAttribute("SameSite")).isEqualTo("Lax");
        assertThat(flow.getMaxAge()).isEqualTo(1200);
        assertThat(identity.oauthStarts).containsExactly("google " + BROWSER_ADDRESS + " " + USER_AGENT + " solved-token");
    }

    @Test
    void should_RefuseProviderSignInStart_when_AnotherSiteStartsIt() throws Exception {
        for (String[] header : new String[][] {
            {"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"}, {"Origin", "https://evil.example"},
            {"Origin", "null"}
        }) {
            MockHttpServletRequest forged = oauthStart("{\"provider\":\"google\"}");
            forged.addHeader(header[0], header[1]);

            MockHttpServletResponse refused = send(forged);

            assertThat(refused.getStatus()).as(header[1]).isEqualTo(403);
            assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"CROSS_ORIGIN\"}");
            assertThat(refused.getCookie(FLOW_COOKIE)).isNull();
        }
        assertThat(identity.oauthStarts).isEmpty();
    }

    /**
     * Identity's refusals the page can act on keep their code; any other answer, such as an Identity without the step
     * or an authorization address that is not HTTPS, is Identity being unavailable.
     */
    @ParameterizedTest
    @CsvSource({
        "PROVIDER_UNAVAILABLE, 400, PROVIDER_UNAVAILABLE",
        "TURNSTILE_REJECTED, 400, TURNSTILE_REJECTED",
        "VALIDATION_ERROR, 400, VALIDATION_ERROR",
        "LOCKED, 423, LOCKED",
        "RATE_LIMITED, 429, RATE_LIMITED",
        "NOT_CONNECTED, 503, NOT_CONNECTED",
        "LOGIN_FAILED, 503, IDENTITY_UNAVAILABLE",
        "Not Found, 503, IDENTITY_UNAVAILABLE",
        "NOT_FOUND, 503, IDENTITY_UNAVAILABLE"
    })
    void should_AnswerProviderSignInStartRefusals(String error, int status, String answered) throws Exception {
        identity.oauthStartError = error;

        MockHttpServletResponse refused = send(oauthStart("{\"provider\":\"google\"}"));

        assertThat(refused.getStatus()).isEqualTo(status);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"" + answered + "\"}");
        assertThat(refused.getCookie(FLOW_COOKIE)).isNull();
    }

    /**
     * The provider returns the browser from its own site, so the return says it is cross-site and carries no Origin
     * of this application; the flow cookie is what ties it to the sign-in this browser started.
     */
    @Test
    void should_SignInAndReturnWhereTheSignInStarted_when_ProviderReturnsADoneSignIn() throws Exception {
        Cookie flow = startedFlow("/calendar?view=week");
        MockHttpServletRequest callback = oauthCallback(flow, "done-code");
        callback.addHeader("Sec-Fetch-Site", "cross-site");
        callback.setParameter("iss", "https://accounts.google.com");
        callback.addHeader("User-Agent", USER_AGENT);
        callback.setRemoteAddr(BROWSER_ADDRESS);

        MockHttpServletResponse signedIn = send(callback);

        assertThat(signedIn.getStatus()).isEqualTo(303);
        assertThat(signedIn.getHeader("Location")).isEqualTo("/calendar?view=week");
        assertThat(signedIn.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(signedIn.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        Cookie session = signedIn.getCookie(VelodeIdentity.ACCESS_COOKIE);
        assertThat(session.getValue()).isEqualTo(SESSION_TOKEN);
        assertThat(session.isHttpOnly()).isTrue();
        assertThat(session.getSecure()).isTrue();
        assertThat(session.getAttribute("SameSite")).isEqualTo("Lax");
        assertThat(signedIn.getCookie(FLOW_COOKIE).getMaxAge()).isZero();
        assertThat(identity.oauthCallbacks).containsExactly(
            "state-1 done-code null https://accounts.google.com " + BROWSER_ADDRESS + " " + USER_AGENT);
    }

    @Test
    void should_KeepContextPath_when_ProviderReturnsTheBrowser() throws Exception {
        Cookie flow = startedFlow("/calendar");
        MockHttpServletRequest done = oauthCallback(flow, "done-code");
        done.setRequestURI("/lista" + VelodeIdentity.OAUTH_CALLBACK_PATH);
        done.setContextPath("/lista");
        MockHttpServletRequest failed = oauthCallback(flow, "wrong-code");
        failed.setRequestURI("/lista" + VelodeIdentity.OAUTH_CALLBACK_PATH);
        failed.setContextPath("/lista");

        MockHttpServletResponse signedIn = send(done);
        assertThat(signedIn.getHeader("Location")).isEqualTo("/lista/calendar");
        assertThat(signedIn.getCookie(VelodeIdentity.ACCESS_COOKIE).getPath()).isEqualTo("/lista");
        assertThat(signedIn.getCookie(FLOW_COOKIE).getPath()).isEqualTo("/lista");
        assertThat(send(failed).getHeader("Location")).isEqualTo("/lista/sign-in?error=OAUTH_FAILED");
    }

    /** An account with an authenticator continues on the application's sign-in page with the same flow. */
    @Test
    void should_AskForTheAuthenticatorCodeOnTheSignInPage_when_TheAccountHasOne() throws Exception {
        Cookie flow = startedFlow("/calendar?view=week");

        MockHttpServletResponse totp = send(oauthCallback(flow, "totp-code"));

        assertThat(totp.getStatus()).isEqualTo(303);
        assertThat(totp.getHeader("Location")).isEqualTo("/sign-in?step=totp&returnTo=%2Fcalendar%3Fview%3Dweek");
        assertThat(totp.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();
        Cookie kept = totp.getCookie(FLOW_COOKIE);
        assertThat(kept.getValue()).isEqualTo(flow.getValue());
        assertThat(kept.getMaxAge()).isEqualTo(1200);

        MockHttpServletRequest code = new MockHttpServletRequest("POST", "/velode-identity/flow/totp");
        code.setContentType("application/json");
        code.setContent("{\"code\":\"123456\"}".getBytes(StandardCharsets.UTF_8));
        code.setCookies(kept);
        MockHttpServletResponse done = send(code);

        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(done.getCookie(VelodeIdentity.ACCESS_COOKIE).getValue()).isEqualTo(SESSION_TOKEN);
        assertThat(done.getCookie(FLOW_COOKIE).getMaxAge()).isZero();
    }

    @ParameterizedTest
    @CsvSource({
        "wrong-code, /sign-in?error=OAUTH_FAILED",
        "unreachable-code, /sign-in?error=IDENTITY_UNAVAILABLE"
    })
    void should_EndTheFlowAndSayWhyOnTheSignInPage_when_ProviderSignInDoesNotFinishHere(String code, String location)
        throws Exception {
        MockHttpServletResponse failed = send(oauthCallback(startedFlow("/calendar"), code));

        assertThat(failed.getStatus()).isEqualTo(303);
        assertThat(failed.getHeader("Location")).isEqualTo(location);
        assertThat(failed.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(failed.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(failed.getCookie(FLOW_COOKIE).getMaxAge()).isZero();
        assertThat(failed.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();
    }

    @Test
    void should_SayTheUserCancelled_when_ProviderReturnsAnError() throws Exception {
        MockHttpServletRequest cancelled = oauthCallback(startedFlow("/calendar"), null);
        cancelled.setParameter("error", "access_denied<script>");

        MockHttpServletResponse failed = send(cancelled);

        assertThat(failed.getHeader("Location")).isEqualTo("/sign-in?error=OAUTH_CANCELLED");
        assertThat(failed.getCookie(FLOW_COOKIE).getMaxAge()).isZero();
        assertThat(identity.oauthCallbacks).containsExactly("state-1 null access_denied<script> null 127.0.0.1 null");
    }

    /** Only a sign-in this browser started with a provider is finished; nothing is asked of Identity otherwise. */
    @Test
    void should_AnswerNoFlow_when_ProviderReturnsWithoutAProviderSignInInTheCookie() throws Exception {
        List<Cookie> cookies = new ArrayList<>();
        cookies.add(null);
        cookies.add(new Cookie(FLOW_COOKIE, FLOW.id() + "." + FLOW.secret()));
        cookies.add(new Cookie(FLOW_COOKIE, FLOW.id() + "." + FLOW.secret() + ".Google.Lw"));
        cookies.add(new Cookie(FLOW_COOKIE, FLOW.id() + "." + FLOW.secret() + ".google"));
        cookies.add(new Cookie(FLOW_COOKIE, "not-a-uuid." + FLOW.secret() + ".google.Lw"));
        cookies.add(new Cookie(FLOW_COOKIE, FLOW.id() + "..google.Lw"));
        for (Cookie cookie : cookies) {
            MockHttpServletResponse refused = send(oauthCallback(cookie, "done-code"));

            assertThat(refused.getStatus()).isEqualTo(303);
            assertThat(refused.getHeader("Location")).isEqualTo("/sign-in?error=NO_FLOW");
            assertThat(refused.getCookie(FLOW_COOKIE).getMaxAge()).isZero();
            assertThat(refused.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();
        }
        assertThat(identity.oauthCallbacks).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "//evil.example", "///evil.example", "/\\evil.example", "https://evil.example",
        "javascript:alert(1)", "calendar", "/calendar\r\nSet-Cookie: injected=1", "/calendar\u0000", "/calendar\t"})
    void should_OnlyReturnToPathsInsideThisApplication_when_ProviderSignInIsDone(String returnTo) throws Exception {
        MockHttpServletResponse signedIn = send(oauthCallback(startedFlow(returnTo), "done-code"));

        assertThat(signedIn.getHeader("Location")).isEqualTo("/");
    }

    /** The cookie is checked again when it is read, so one written by something else cannot send users away either. */
    @Test
    void should_ReturnHome_when_FlowCookieNamesAnAddressOutsideThisApplication() throws Exception {
        for (String returnTo : List.of("//evil.example", "https://evil.example", "/\\evil.example")) {
            String encoded = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(returnTo.getBytes(StandardCharsets.UTF_8));
            Cookie forged = new Cookie(FLOW_COOKIE, FLOW.id() + "." + FLOW.secret() + ".google." + encoded);

            MockHttpServletResponse totp = send(oauthCallback(forged, "totp-code"));
            MockHttpServletResponse signedIn = send(oauthCallback(forged, "done-code"));

            assertThat(totp.getHeader("Location")).as(returnTo).isEqualTo("/sign-in?step=totp&returnTo=%2F");
            assertThat(signedIn.getHeader("Location")).as(returnTo).isEqualTo("/");
        }
        Cookie unreadable = new Cookie(FLOW_COOKIE, FLOW.id() + "." + FLOW.secret() + ".google.%%%");
        assertThat(send(oauthCallback(unreadable, "done-code")).getHeader("Location")).isEqualTo("/");
    }

    /** Nothing but a code reaches the sign-in page's address, whatever Identity or the provider sent. */
    @ParameterizedTest
    @ValueSource(strings = {"<script>alert(1)</script>", "oauth_failed", "OAUTH FAILED", "OAUTH_FAILED&x=1",
        "OAUTH_FAILED\r\nSet-Cookie: injected=1", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
    void should_SayOnlyThatSignInFailed_when_IdentitysAnswerIsNoErrorCode(String error) throws Exception {
        identity.oddError = error;

        MockHttpServletResponse failed = send(oauthCallback(startedFlow("/calendar"), "odd-code"));

        assertThat(failed.getHeader("Location")).isEqualTo("/sign-in?error=LOGIN_FAILED");
    }

    /** A provider returns with a GET or with a form: nothing else is its return, whatever it carries. */
    @ParameterizedTest
    @CsvSource({"PUT, ''", "DELETE, ''", "PATCH, ''", "HEAD, ''", "OPTIONS, ''", "TRACE, ''", "PUT, /lista"})
    void should_RefuseProviderReturn_when_ItIsNeitherAGetNorAForm(String method, String contextPath) throws Exception {
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletRequest sent = under(contextPath, oauthCallback(startedFlow("/calendar"), "done-code"));
        sent.setMethod(method);
        sent.setContentType("application/x-www-form-urlencoded");
        MockHttpServletResponse refused = new MockHttpServletResponse();

        sharing.doFilter(sent, refused, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(refused.getStatus()).isEqualTo(405);
        assertThat(refused.getHeader("Allow")).isEqualTo("GET, POST");
        assertThat(refused.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(refused.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(refused.getHeader("Location")).isNull();
        assertThat(refused.getCookies()).isEmpty();
        assertThat(identity.oauthCallbacks).isEmpty();
        assertThat(identity.shared).isEmpty();
    }

    /**
     * An account with a second factor continues on the page with the one Identity asks for first. The page learns
     * which ones the account can give, when Identity names any, and the flow stays in its cookie.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "NONE", value = {
        "TOTP         | NONE              | {\"next\":\"TOTP\"}",
        "TOTP         | TOTP              | {\"next\":\"TOTP\",\"methods\":[\"TOTP\"]}",
        "SECURITY_KEY | SECURITY_KEY      | {\"next\":\"SECURITY_KEY\",\"methods\":[\"SECURITY_KEY\"]}",
        "TOTP         | TOTP,SECURITY_KEY | {\"next\":\"TOTP\",\"methods\":[\"TOTP\",\"SECURITY_KEY\"]}",
        "SECURITY_KEY | SECURITY_KEY,TOTP | {\"next\":\"SECURITY_KEY\",\"methods\":[\"SECURITY_KEY\",\"TOTP\"]}",
        "SECURITY_KEY | NONE              | {\"next\":\"SECURITY_KEY\"}"
    })
    void should_TellThePageWhichSecondFactorsTheAccountCanGive(String next, String methods, String answer)
        throws Exception {
        identity.secondFactor = new LoginStep(LoginStep.Next.valueOf(next), FLOW, null, null, methods(methods), null);

        MockHttpServletResponse asked = send(flowStep("code", "{\"code\":\"12345678\"}", flowCookie(FLOW)));

        assertThat(asked.getStatus()).isEqualTo(200);
        assertThat(asked.getContentAsString()).isEqualTo(answer);
        assertThat(json(asked)).doesNotContainKey("options");
        assertThat(asked.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(asked.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();
        assertKept(asked.getCookie(FLOW_COOKIE), FLOW);
    }

    /**
     * The security key of an account signs on the application's page: one step gives the page what the browser
     * signs, as the JSON text Identity wrote, and the next takes the browser's answer with the Turnstile token of a
     * page that had to solve one. The flow stays in its cookie until the sign-in is done.
     */
    @Test
    void should_GiveThePageWhatTheSecurityKeySignsAndSignInWithItsAnswer() throws Exception {
        String browser = BROWSER_ADDRESS + " " + USER_AGENT;
        Cookie flow = flowCookie(FLOW);

        MockHttpServletResponse offered = send(flowStep("security-key-options", "{}", flow));

        assertThat(offered.getStatus()).isEqualTo(200);
        assertThat(offered.getContentAsString())
            .isEqualTo("{\"next\":\"SECURITY_KEY\",\"options\":" + quoted(KEY_OPTIONS) + "}");
        assertThat(json(offered)).containsOnlyKeys("next", "options").containsEntry("options", KEY_OPTIONS);
        assertThat(offered.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(offered.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(offered.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();
        assertKept(offered.getCookie(FLOW_COOKIE), FLOW);

        MockHttpServletResponse wrong = send(flowStep("security-key", "{\"credential\":\"{}\"}", flow));

        assertThat(wrong.getStatus()).isEqualTo(400);
        assertThat(wrong.getContentAsString()).isEqualTo("{\"error\":\"INVALID_CREDENTIAL\"}");
        // The flow goes on: its cookie is neither ended nor replaced, and nobody is signed in.
        assertThat(wrong.getCookies()).isEmpty();

        MockHttpServletResponse done = send(flowStep("security-key",
            "{\"credential\":" + quoted(CREDENTIAL) + ",\"turnstileToken\":\"key-token\"}", flow));

        assertThat(done.getStatus()).isEqualTo(200);
        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertSignedIn(done);
        assertThat(identity.steps).containsExactly(
            "security-key-options " + FLOW.id() + " " + browser,
            "security-key " + FLOW.id() + " {} " + browser + " null",
            "security-key " + FLOW.id() + " " + CREDENTIAL + " " + browser + " key-token");
    }

    /** When Identity names the second factors along with the options, the page gets both. */
    @Test
    void should_AnswerTheSecondFactorsBeforeTheOptions_when_AStepGivesBoth() throws Exception {
        identity.keyMethods = List.of("TOTP", "SECURITY_KEY");

        MockHttpServletResponse offered = send(flowStep("security-key-options", "{}", flowCookie(FLOW)));

        assertThat(offered.getContentAsString()).isEqualTo(
            "{\"next\":\"SECURITY_KEY\",\"methods\":[\"TOTP\",\"SECURITY_KEY\"],\"options\":" + quoted(KEY_OPTIONS) + "}");
        assertThat(json(offered)).containsOnlyKeys("next", "methods", "options")
            .containsEntry("methods", List.of("TOTP", "SECURITY_KEY")).containsEntry("options", KEY_OPTIONS);
    }

    /**
     * A passkey sign-in needs no flow to start: like an email sign-in's start it begins one, whatever flow cookie the
     * browser still carries, and keeps it in the cookie. The page only gets what the browser signs.
     */
    @Test
    void should_StartAPasskeySignInAndKeepItsFlowInTheCookie() throws Exception {
        List<Cookie> carried = new ArrayList<>();
        carried.add(null);
        carried.add(flowCookie(FLOW));
        carried.add(new Cookie(FLOW_COOKIE, flowCookieValue()));
        carried.add(new Cookie(FLOW_COOKIE, "not-a-flow"));
        for (Cookie earlier : carried) {
            String sent = earlier == null ? "none" : earlier.getValue();

            MockHttpServletResponse started = send(flowStep("passkey-options", "{}", earlier));

            assertThat(started.getStatus()).as(sent).isEqualTo(200);
            assertThat(started.getContentAsString()).as(sent)
                .isEqualTo("{\"next\":\"PASSKEY\",\"options\":" + quoted(KEY_OPTIONS) + "}");
            assertThat(json(started)).as(sent).containsOnlyKeys("next", "options").containsEntry("options", KEY_OPTIONS);
            assertThat(started.getHeader("Cache-Control")).as(sent).isEqualTo("no-store");
            assertThat(started.getCookie(VelodeIdentity.ACCESS_COOKIE)).as(sent).isNull();
            assertKept(started.getCookie(FLOW_COOKIE), PASSKEY_FLOW);
            assertThat(started.getCookie(FLOW_COOKIE).getPath()).as(sent).isEqualTo("/");
        }
        // A page may also send no body at all.
        MockHttpServletResponse bare = send(flowStep("passkey-options", "", null));
        assertThat(bare.getStatus()).isEqualTo(200);
        assertKept(bare.getCookie(FLOW_COOKIE), PASSKEY_FLOW);

        assertThat(identity.steps).hasSize(5).containsOnly("passkey-options " + BROWSER_ADDRESS + " " + USER_AGENT);
    }

    /** The flow the start kept is the one the passkey's answer finishes; a signature Identity refuses signs nobody in. */
    @Test
    void should_SignInWithThePasskey_when_IdentityAcceptsWhatItSigned() throws Exception {
        String browser = BROWSER_ADDRESS + " " + USER_AGENT;
        Cookie flow = send(flowStep("passkey-options", "{}", null)).getCookie(FLOW_COOKIE);

        MockHttpServletResponse wrong = send(flowStep("passkey", "{\"credential\":\"{}\"}", flow));

        assertThat(wrong.getStatus()).isEqualTo(400);
        assertThat(wrong.getContentAsString()).isEqualTo("{\"error\":\"INVALID_CREDENTIAL\"}");
        assertThat(wrong.getCookies()).isEmpty();

        // A passkey sign-in takes no Turnstile token, so one the page sends anyway goes nowhere.
        MockHttpServletResponse done = send(flowStep("passkey",
            "{\"credential\":" + quoted(CREDENTIAL) + ",\"turnstileToken\":\"ignored-token\"}", flow));

        assertThat(done.getStatus()).isEqualTo(200);
        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertSignedIn(done);
        assertThat(identity.steps).containsExactly(
            "passkey-options " + browser,
            "passkey " + PASSKEY_FLOW.id() + " {} " + browser,
            "passkey " + PASSKEY_FLOW.id() + " " + CREDENTIAL + " " + browser);
    }

    /** The cookies of a sign-in with a key belong to the application, below the context path it is served at. */
    @Test
    void should_KeepContextPath_when_SigningInWithAPasskey() throws Exception {
        MockHttpServletRequest start = flowStep("passkey-options", "{}", null);
        start.setRequestURI("/lista/velode-identity/flow/passkey-options");
        start.setContextPath("/lista");
        MockHttpServletResponse started = send(start);

        assertThat(started.getStatus()).isEqualTo(200);
        assertThat(started.getCookie(FLOW_COOKIE).getPath()).isEqualTo("/lista");

        MockHttpServletRequest answer = flowStep("passkey", "{\"credential\":" + quoted(CREDENTIAL) + "}",
            started.getCookie(FLOW_COOKIE));
        answer.setRequestURI("/lista/velode-identity/flow/passkey");
        answer.setContextPath("/lista");
        MockHttpServletResponse done = send(answer);

        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(done.getCookie(VelodeIdentity.ACCESS_COOKIE).getPath()).isEqualTo("/lista");
        assertThat(done.getCookie(FLOW_COOKIE).getPath()).isEqualTo("/lista");
        assertThat(done.getCookie(FLOW_COOKIE).getMaxAge()).isZero();
    }

    /** Only text is a credential or a token: anything else in their place reaches Identity as none. */
    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"credential\":{\"id\":\"AQID\"},\"turnstileToken\":{\"token\":\"t\"}}",
        "{\"credential\":7,\"turnstileToken\":7}", "{\"credential\":[\"AQID\"],\"turnstileToken\":[\"t\"]}",
        "{\"Credential\":\"{}\",\"turnstile_token\":\"t\"}"})
    void should_PassNoCredential_when_ThePageSendsNoneAsText(String body) throws Exception {
        String browser = BROWSER_ADDRESS + " " + USER_AGENT;

        MockHttpServletResponse key = send(flowStep("security-key", body, flowCookie(FLOW)));
        MockHttpServletResponse passkey = send(flowStep("passkey", body, flowCookie(PASSKEY_FLOW)));

        assertThat(key.getContentAsString()).isEqualTo("{\"error\":\"INVALID_CREDENTIAL\"}");
        assertThat(passkey.getContentAsString()).isEqualTo("{\"error\":\"INVALID_CREDENTIAL\"}");
        assertThat(identity.steps).containsExactly(
            "security-key " + FLOW.id() + " null " + browser + " null",
            "passkey " + PASSKEY_FLOW.id() + " null " + browser);
    }

    /**
     * Identity's refusals keep their meaning for the page: a key that was not accepted and an application that may
     * not offer passkeys are the page's to show, as a wrong code is. None of them signs anybody in or touches the flow.
     */
    @ParameterizedTest
    @CsvSource({
        "INVALID_CREDENTIAL, 400",
        "PASSKEYS_UNAVAILABLE, 400",
        "TURNSTILE_REJECTED, 400",
        "VALIDATION_ERROR, 400",
        "ACCESS_DENIED, 403",
        "LOCKED, 423",
        "RATE_LIMITED, 429",
        "NOT_CONNECTED, 503",
        "LOGIN_FAILED, 503"
    })
    void should_AnswerIdentitysRefusalsOfSecurityKeyAndPasskeyStepsWithTheirStatus(String error, int status)
        throws Exception {
        identity.keyError = error;

        for (String step : List.of("security-key-options", "security-key", "passkey-options", "passkey")) {
            MockHttpServletResponse refused = send(
                flowStep(step, "{\"credential\":" + quoted(CREDENTIAL) + "}", flowCookie(flowOf(step))));

            assertThat(refused.getStatus()).as(step).isEqualTo(status);
            assertThat(refused.getContentAsString()).as(step).isEqualTo("{\"error\":\"" + error + "\"}");
            assertThat(json(refused)).as(step).containsOnlyKeys("error");
            assertThat(refused.getHeader("Cache-Control")).as(step).isEqualTo("no-store");
            assertThat(refused.getCookies()).as(step).isEmpty();
        }
        assertThat(identity.steps).hasSize(4);
    }

    @ParameterizedTest
    @ValueSource(strings = {"security-key-options", "security-key", "passkey-options", "passkey"})
    void should_AnswerUnavailable_when_IdentityCannotBeReachedForASecurityKeyOrPasskeyStep(String step)
        throws Exception {
        identity.outOfReach = true;

        MockHttpServletResponse unavailable = send(
            flowStep(step, "{\"credential\":" + quoted(CREDENTIAL) + "}", flowCookie(flowOf(step))));

        assertThat(unavailable.getStatus()).isEqualTo(503);
        assertThat(unavailable.getContentAsString()).isEqualTo("{\"error\":\"IDENTITY_UNAVAILABLE\"}");
        assertThat(unavailable.getCookies()).isEmpty();
    }

    /**
     * The steps of a key are JSON steps like the others: another site cannot start a passkey sign-in in the user's
     * browser, nor continue the flow its cookie holds.
     */
    @ParameterizedTest
    @ValueSource(strings = {"security-key-options", "security-key", "passkey-options", "passkey"})
    void should_RefuseSecurityKeyAndPasskeySteps_when_AnotherSiteSendsThem(String step) throws Exception {
        String body = "{\"credential\":" + quoted(CREDENTIAL) + "}";
        Cookie flow = flowCookie(flowOf(step));
        for (String[] header : new String[][] {
            {"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"}, {"Origin", "https://evil.example"},
            {"Origin", "https://lista.velode.io.evil.example"}, {"Origin", "http://lista.velode.io"}, {"Origin", "null"}
        }) {
            MockHttpServletRequest forged = flowStep(step, body, flow);
            forged.addHeader(header[0], header[1]);

            MockHttpServletResponse refused = send(forged);

            assertThat(refused.getStatus()).as(header[1]).isEqualTo(403);
            assertThat(refused.getContentAsString()).as(header[1]).isEqualTo("{\"error\":\"CROSS_ORIGIN\"}");
            assertThat(refused.getCookies()).as(header[1]).isEmpty();
        }
        assertThat(identity.steps).isEmpty();

        MockHttpServletRequest own = flowStep(step, body, flow);
        own.addHeader("Sec-Fetch-Site", "same-origin");
        own.addHeader("Origin", APP_ORIGIN);
        assertThat(send(own).getStatus()).isEqualTo(200);
        assertThat(identity.steps).hasSize(1);
    }

    /**
     * What a key signed is larger than anything a user types, so the two steps that carry it take up to 32 KB. Every
     * other step, those that ask for a key's options among them, still takes 8 KB at most, to the byte.
     */
    @ParameterizedTest
    @CsvSource({
        "start, 8192, true", "start, 8193, false",
        "resend, 8192, true", "resend, 8193, false",
        "code, 8192, true", "code, 8193, false",
        "totp, 8192, true", "totp, 8193, false",
        "oauth-start, 8192, true", "oauth-start, 8193, false",
        "security-key-options, 8192, true", "security-key-options, 8193, false",
        "passkey-options, 8192, true", "passkey-options, 8193, false", "passkey-options, 32768, false",
        "security-key, 8193, true", "security-key, 32768, true", "security-key, 32769, false",
        "security-key, 65536, false",
        "passkey, 8193, true", "passkey, 32768, true", "passkey, 32769, false", "passkey, 65536, false"
    })
    void should_TakeBodiesUpToTheLimitOfTheirStep(String step, int bytes, boolean taken) throws Exception {
        String fields = switch (step) {
            case "start" -> "\"email\":\"user@velode.io\",";
            case "code", "totp" -> "\"code\":\"123456\",";
            case "oauth-start" -> "\"provider\":\"google\",";
            case "security-key", "passkey" -> "\"credential\":" + quoted(CREDENTIAL) + ",";
            default -> "";
        };
        String open = "{" + fields + "\"padding\":\"";
        MockHttpServletRequest request = flowStep(step, open + "a".repeat(bytes - open.length() - 2) + "\"}",
            flowCookie(flowOf(step)));
        assertThat(request.getContentLength()).isEqualTo(bytes);

        MockHttpServletResponse answered = send(request);

        if (taken) {
            assertThat(answered.getStatus()).isEqualTo(200);
            assertThat(json(answered)).containsKey("next").doesNotContainKey("error");
            assertThat(identity.steps.size() + identity.oauthStarts.size()).isEqualTo(1);
        } else {
            assertThat(answered.getStatus()).isEqualTo(400);
            assertThat(answered.getContentAsString()).isEqualTo("{\"error\":\"INVALID_REQUEST\"}");
            assertThat(answered.getCookies()).isEmpty();
            assertThat(identity.steps).isEmpty();
            assertThat(identity.oauthStarts).isEmpty();
        }
    }

    /** The limit counts bytes, as they travel, not the characters they spell. */
    @Test
    void should_CountTheBytesOfACredentialNotItsCharacters() throws Exception {
        String open = "{\"credential\":" + quoted(CREDENTIAL) + ",\"padding\":\"";
        // 16 384 characters of two bytes each fill the 32 KB alone.
        String body = open + "\u00e9".repeat(16384) + "\"}";
        assertThat(body.length()).isLessThan(32768);

        MockHttpServletResponse refused = send(flowStep("security-key", body, flowCookie(FLOW)));

        assertThat(refused.getStatus()).isEqualTo(400);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"INVALID_REQUEST\"}");
        assertThat(identity.steps).isEmpty();
    }

    /**
     * The options are JSON text inside a JSON answer: whatever Identity wrote in them, quotes, backslashes and
     * control characters included, the answer stays one JSON object and the page reads back the very same text.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "{\"challenge\":\"a\\\"b\",\"rpId\":\"velode.io\",\"extensions\":{\"appid\":\"https:\\/\\/velode.io\"}}",
        "\"", "\\", "\\\"", "\\\\\"", "\"}", "\",\"next\":\"DONE\",\"x\":\"", "C:\\keys\\new \\u0041 \\n \\",
        "line\nbreak\rreturn\ttab\bbackspace\fform feed",
        "\u0000\u0001\u0002\u001e\u001f\u007f\u0080\u009f",
        "caf\u00e9 \u00f1 \u4e2d \ud83d\ude00 \u2028\u2029 \ufeff",
        "</script><!-- ]]> ' & <",
        "", " "
    })
    void should_AnswerValidJson_when_TheOptionsHoldQuotesBackslashesOrControlCharacters(String options)
        throws Exception {
        identity.keyOptions = options;
        identity.keyMethods = List.of("TOTP", "SECURITY_KEY");

        MockHttpServletResponse key = send(flowStep("security-key-options", "{}", flowCookie(FLOW)));
        MockHttpServletResponse passkey = send(flowStep("passkey-options", "{}", null));

        assertThat(key.getStatus()).isEqualTo(200);
        assertThat(json(key)).containsOnlyKeys("next", "methods", "options").containsEntry("next", "SECURITY_KEY")
            .containsEntry("methods", List.of("TOTP", "SECURITY_KEY")).containsEntry("options", options);
        assertThat(passkey.getStatus()).isEqualTo(200);
        assertThat(json(passkey)).containsOnlyKeys("next", "options").containsEntry("next", "PASSKEY")
            .containsEntry("options", options);
        // No control character JSON forbids travels as it is.
        assertThat(key.getContentAsString(StandardCharsets.UTF_8).chars()).noneMatch(character -> character < 0x20);
        assertThat(passkey.getContentAsString(StandardCharsets.UTF_8).chars()).noneMatch(character -> character < 0x20);
    }

    /**
     * A provider sign-in of an account with a second factor continues on the application's sign-in page with the one
     * Identity asks for first, a security key as well as an authenticator code. The page is told which ones the
     * account can give only when there is a choice, and the flow cookie stays as the start set it.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "NONE", value = {
        "TOTP         | NONE              | step=totp",
        "TOTP         | TOTP              | step=totp",
        "SECURITY_KEY | NONE              | step=security-key",
        "SECURITY_KEY | SECURITY_KEY      | step=security-key",
        "TOTP         | TOTP,SECURITY_KEY | step=totp&methods=TOTP,SECURITY_KEY",
        "SECURITY_KEY | TOTP,SECURITY_KEY | step=security-key&methods=TOTP,SECURITY_KEY",
        "SECURITY_KEY | SECURITY_KEY,TOTP | step=security-key&methods=SECURITY_KEY,TOTP"
    })
    void should_AskForTheSecondFactorOnTheSignInPage_when_ProviderSignInNeedsOne(
        String next, String methods, String query
    ) throws Exception {
        Cookie flow = startedFlow("/calendar?view=week");
        identity.secondFactor = new LoginStep(LoginStep.Next.valueOf(next), FLOW, null, null, methods(methods), null);

        MockHttpServletResponse asked = send(oauthCallback(flow, "second-factor-code"));

        assertThat(asked.getStatus()).isEqualTo(303);
        assertThat(asked.getHeader("Location")).isEqualTo("/sign-in?" + query + "&returnTo=%2Fcalendar%3Fview%3Dweek");
        assertThat(asked.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(asked.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(asked.getContentAsString()).isEmpty();
        assertThat(asked.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();
        Cookie kept = asked.getCookie(FLOW_COOKIE);
        assertThat(kept.getValue()).isEqualTo(flow.getValue());
        assertThat(kept.getMaxAge()).isEqualTo(1200);
        assertThat(kept.isHttpOnly()).isTrue();
        assertThat(kept.getSecure()).isTrue();
        assertThat(kept.getAttribute("SameSite")).isEqualTo("Lax");
    }

    /** The flow a provider sign-in left in the cookie is the one the security key finishes on the page. */
    @Test
    void should_FinishAProviderSignInWithTheSecurityKey_when_TheAccountHasOne() throws Exception {
        Cookie flow = startedFlow("/calendar");
        identity.secondFactor = new LoginStep(
            LoginStep.Next.SECURITY_KEY, FLOW, null, null, List.of("SECURITY_KEY"), null);
        MockHttpServletResponse asked = send(oauthCallback(flow, "second-factor-code"));
        assertThat(asked.getHeader("Location")).isEqualTo("/sign-in?step=security-key&returnTo=%2Fcalendar");

        MockHttpServletResponse offered = send(flowStep("security-key-options", "{}", asked.getCookie(FLOW_COOKIE)));

        assertThat(json(offered)).containsEntry("next", "SECURITY_KEY").containsEntry("options", KEY_OPTIONS);
        assertKept(offered.getCookie(FLOW_COOKIE), FLOW);

        // The browser carries the cookie of the last answer; the one the provider's return left works the same.
        for (Cookie carried : List.of(offered.getCookie(FLOW_COOKIE), asked.getCookie(FLOW_COOKIE))) {
            MockHttpServletResponse done = send(
                flowStep("security-key", "{\"credential\":" + quoted(CREDENTIAL) + "}", carried));

            assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
            assertSignedIn(done);
        }
    }

    @Test
    void should_KeepContextPath_when_ProviderSignInGoesOnWithTheSecurityKey() throws Exception {
        Cookie flow = startedFlow("/calendar");
        identity.secondFactor = new LoginStep(
            LoginStep.Next.SECURITY_KEY, FLOW, null, null, List.of("TOTP", "SECURITY_KEY"), null);
        MockHttpServletRequest callback = oauthCallback(flow, "second-factor-code");
        callback.setRequestURI("/lista" + VelodeIdentity.OAUTH_CALLBACK_PATH);
        callback.setContextPath("/lista");

        MockHttpServletResponse asked = send(callback);

        assertThat(asked.getStatus()).isEqualTo(303);
        assertThat(asked.getHeader("Location"))
            .isEqualTo("/lista/sign-in?step=security-key&methods=TOTP,SECURITY_KEY&returnTo=%2Fcalendar");
        assertThat(asked.getCookie(FLOW_COOKIE).getPath()).isEqualTo("/lista");
        assertThat(asked.getCookie(FLOW_COOKIE).getValue()).isEqualTo(flow.getValue());
    }

    /** A provider's return goes on only with a second factor; any other step is none the sign-in page can take. */
    @ParameterizedTest
    @ValueSource(strings = {"PASSKEY", "EMAIL_CODE"})
    void should_EndTheFlow_when_ProviderSignInWouldGoOnWithAnotherStep(String next) throws Exception {
        Cookie flow = startedFlow("/calendar");
        identity.secondFactor = new LoginStep(LoginStep.Next.valueOf(next), FLOW, null, null, List.of(), KEY_OPTIONS);

        MockHttpServletResponse failed = send(oauthCallback(flow, "second-factor-code"));

        assertThat(failed.getStatus()).isEqualTo(303);
        assertThat(failed.getHeader("Location")).isEqualTo("/sign-in?error=LOGIN_FAILED");
        assertThat(failed.getCookie(FLOW_COOKIE).getMaxAge()).isZero();
        assertThat(failed.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();
    }

    /**
     * The script that lets a page use keys is a file of the connector, served from the application's own origin and
     * below its context path, the same for every browser: it sets no cookie, asks Identity nothing and may be cached.
     */
    @ParameterizedTest
    @CsvSource({"GET, ''", "HEAD, ''", "GET, /lista", "HEAD, /lista"})
    void should_ServeTheSecurityKeyScriptFromTheApplicationsOwnOrigin(String method, String contextPath)
        throws Exception {
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletRequest request = new MockHttpServletRequest(method, contextPath + SCRIPT_PATH);
        request.setContextPath(contextPath);
        request.setCookies(new Cookie(VelodeIdentity.ACCESS_COOKIE, SESSION_TOKEN), flowCookie(FLOW));
        MockHttpServletResponse served = new MockHttpServletResponse();

        filter.doFilter(request, served, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(served.getStatus()).isEqualTo(200);
        assertThat(served.getContentType()).isEqualToIgnoringCase("text/javascript;charset=UTF-8");
        assertThat(served.getCharacterEncoding()).isEqualToIgnoringCase("UTF-8");
        assertThat(served.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(served.getHeader("Cache-Control")).isEqualTo("public, max-age=3600");
        assertThat(served.getHeader("Location")).isNull();
        assertThat(served.getCookies()).isEmpty();
        if ("GET".equals(method)) {
            assertThat(served.getContentAsByteArray()).isNotEmpty().isEqualTo(script());
        }
        assertThat(identity.steps).isEmpty();
        assertThat(identity.signedOut).isEmpty();
    }

    /**
     * What the page gets is the connector's own script: it defines {@code VelodeIdentityKeys}, names no other
     * origin, and every step it calls is one the connector serves beside it.
     */
    @Test
    void should_ServeAScriptThatDefinesVelodeIdentityKeysAndCallsOnlyTheConnectorsSteps() throws Exception {
        MockHttpServletResponse served = send(new MockHttpServletRequest("GET", SCRIPT_PATH));

        String script = new String(served.getContentAsByteArray(), StandardCharsets.UTF_8);
        assertThat(script).isNotBlank().doesNotContain("\ufffd")
            .containsPattern("(globalThis|window|self)\\.VelodeIdentityKeys\\s*=")
            .contains("securityKey(", "passkey(", "register(", "supported", "navigator.credentials.get",
                "navigator.credentials.create")
            .doesNotContain("http://", "https://");
        Set<String> called = new LinkedHashSet<>();
        Matcher step = Pattern.compile("[\"'](/(?:flow|account)/[^\"']*)[\"']").matcher(script);
        while (step.find()) {
            called.add(step.group(1));
        }
        assertThat(called).containsExactlyInAnyOrder(
            "/flow/security-key-options", "/flow/security-key", "/flow/passkey-options", "/flow/passkey",
            "/account/security-keys/registration-options", "/account/security-keys/register");
        for (String path : called) {
            if (path.startsWith("/account/")) {
                // The two steps that add a key are the settings page's, and take the session of its user.
                MockHttpServletResponse answered = send(keysRequest("POST", path.substring("/account/".length()),
                    "{\"name\":\"Desk key\",\"credential\":" + quoted(NEW_CREDENTIAL) + "}"));

                assertThat(answered.getStatus()).as(path).isEqualTo(200);
                assertThat(json(answered)).as(path).doesNotContainKey("error");
                continue;
            }
            String name = path.substring("/flow/".length());
            MockHttpServletResponse answered = send(
                flowStep(name, "{\"credential\":" + quoted(CREDENTIAL) + "}", flowCookie(flowOf(name))));

            assertThat(answered.getStatus()).as(path).isEqualTo(200);
            assertThat(json(answered)).as(path).containsKey("next");
        }
        assertThat(identity.keySteps).containsExactlyInAnyOrder(
            "registration-options", "register Desk key " + NEW_CREDENTIAL);
    }

    /** The script is only read: anything else is refused before it is served, and never reaches the application. */
    @ParameterizedTest
    @CsvSource({"POST, ''", "PUT, ''", "DELETE, ''", "PATCH, ''", "OPTIONS, ''", "POST, /lista"})
    void should_RefuseTheSecurityKeyScript_when_ItIsNotAGetOrAHead(String method, String contextPath) throws Exception {
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletRequest request = new MockHttpServletRequest(method, contextPath + SCRIPT_PATH);
        request.setContextPath(contextPath);
        request.setContentType("application/json");
        request.setContent("{}".getBytes(StandardCharsets.UTF_8));
        request.addHeader("Origin", APP_ORIGIN);
        MockHttpServletResponse refused = new MockHttpServletResponse();

        filter.doFilter(request, refused, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(refused.getStatus()).isEqualTo(405);
        assertThat(refused.getHeader("Allow")).isEqualTo("GET, HEAD");
        assertThat(refused.getContentAsByteArray()).isEmpty();
        assertThat(refused.getCookies()).isEmpty();
        assertThat(identity.steps).isEmpty();
    }

    /** Only the script's own address is the connector's; its neighbours are the application's to answer. */
    @ParameterizedTest
    @ValueSource(strings = {"/velode-identity/webauthn.js/", "/velode-identity/webauthn.jsx", "/velode-identity/webauthn",
        "/velode-identity/WebAuthn.js", "/velode-identity/webauthn.js.map", "/lista/velode-identity/webauthn.js",
        "/webauthn.js"})
    void should_LeaveAddressesBesideTheScriptToTheApplication(String path) throws Exception {
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isSameAs(request);
        assertThat(response.getContentAsByteArray()).isEmpty();
        assertThat(response.getHeaderNames()).isEmpty();
    }

    /**
     * The settings page lists the signed-in user's security keys through the connector: each key with what the page
     * shows of it, a last use only for a key that has signed in, and whether this application can add one.
     */
    @Test
    void should_ListTheSignedInUsersSecurityKeys() throws Exception {
        MockHttpServletResponse listed = send(keysRequest("GET", "security-keys", null));

        assertThat(listed.getStatus()).isEqualTo(200);
        assertThat(listed.getContentAsString()).isEqualTo("{\"available\":true,\"keys\":["
            + "{\"id\":\"" + KEY_ID + "\",\"name\":\"Office key\",\"createdAt\":\"2026-11-02T09:30:00Z\","
            + "\"lastUsedAt\":\"2026-12-01T18:45:10Z\",\"usable\":true},"
            + "{\"id\":\"" + OTHER_KEY_ID + "\",\"name\":\"Old laptop\",\"createdAt\":\"2025-03-14T12:00:00Z\","
            + "\"usable\":false}]}");
        assertThat(listed.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(listed.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(listed.getCookies()).isEmpty();
        assertThat(json(listed)).containsOnlyKeys("available", "keys").containsEntry("available", true);
        assertThat(keysOf(listed)).extracting(key -> key.get("usable")).containsExactly(true, false);
        assertThat(keysOf(listed).get(1)).doesNotContainKey("lastUsedAt");
        assertThat(identity.keySteps).containsExactly("list");
        assertThat(identity.keyCallers).containsExactly(SESSION_TOKEN + " " + BROWSER_ADDRESS + " " + USER_AGENT);
    }

    /** A user without keys has an empty list, and the page still learns whether this application can add one. */
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void should_ListNoKeysAndSayWhetherOneCanBeAdded_when_TheUserHasNone(boolean available) throws Exception {
        identity.keys = List.of();
        identity.keysAvailable = available;

        MockHttpServletResponse listed = send(keysRequest("GET", "security-keys", null));

        assertThat(listed.getStatus()).isEqualTo(200);
        assertThat(listed.getContentAsString()).isEqualTo("{\"available\":" + available + ",\"keys\":[]}");
        assertThat(json(listed)).containsEntry("available", available).containsEntry("keys", List.of());
    }

    /**
     * What the browser creates a key from reaches the page as the JSON text Identity wrote, alone: the page parses
     * it and hands it to the browser.
     */
    @Test
    void should_GiveThePageWhatTheBrowserCreatesAKeyFrom() throws Exception {
        MockHttpServletResponse offered = send(keysRequest("POST", "security-keys/registration-options", "{}"));

        assertThat(offered.getStatus()).isEqualTo(200);
        assertThat(offered.getContentAsString()).isEqualTo("{\"options\":" + quoted(REGISTRATION_OPTIONS) + "}");
        assertThat(json(offered)).containsOnlyKeys("options").containsEntry("options", REGISTRATION_OPTIONS);
        assertThat(offered.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(offered.getCookies()).isEmpty();
        assertThat(identity.keySteps).containsExactly("registration-options");
        assertThat(identity.keyCallers).containsExactly(SESSION_TOKEN + " " + BROWSER_ADDRESS + " " + USER_AGENT);

        // The page need not send a body to ask for them.
        assertThat(send(keysRequest("POST", "security-keys/registration-options", "")).getStatus()).isEqualTo(200);
    }

    /** The key the browser created is added under the name the page gives it, and the page is given the list again. */
    @Test
    void should_AddTheKeyTheBrowserCreatedAndAnswerTheList() throws Exception {
        MockHttpServletResponse added = send(keysRequest("POST", "security-keys/register",
            "{\"name\":\"Desk key\",\"credential\":" + quoted(NEW_CREDENTIAL) + ",\"keyId\":\"" + KEY_ID + "\"}"));

        assertThat(added.getStatus()).isEqualTo(200);
        assertThat(json(added)).containsOnlyKeys("available", "keys").containsEntry("available", true);
        assertThat(keysOf(added)).extracting(key -> key.get("name"))
            .containsExactly("Office key", "Old laptop", "Desk key");
        assertThat(keysOf(added).get(2)).isEqualTo(Map.of("id", NEW_KEY_ID.toString(), "name", "Desk key",
            "createdAt", "2026-12-01T18:45:10Z", "usable", true));
        assertThat(added.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(added.getCookies()).isEmpty();
        assertThat(identity.keySteps).containsExactly("register Desk key " + NEW_CREDENTIAL);
        assertThat(identity.keyCallers).containsExactly(SESSION_TOKEN + " " + BROWSER_ADDRESS + " " + USER_AGENT);
    }

    /** Only text is a name or a credential: anything else the page sends in their place is passed as none. */
    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"name\":7,\"credential\":{\"id\":\"CgsM\"}}",
        "{\"name\":[\"Desk key\"],\"credential\":[\"{}\"]}", "{\"Name\":\"Desk key\",\"Credential\":\"{}\"}",
        "{\"keyId\":\"Desk key\"}", ""})
    void should_PassNoNameOrCredential_when_ThePageSendsNoneAsText(String body) throws Exception {
        MockHttpServletResponse refused = send(keysRequest("POST", "security-keys/register", body));

        assertThat(refused.getStatus()).isEqualTo(400);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"INVALID_NAME\"}");
        assertThat(identity.keySteps).containsExactly("register null null");
    }

    /** The page names the key to remove by its id, and is given the list without it. */
    @Test
    void should_RemoveTheKeyThePageNamesAndAnswerTheList() throws Exception {
        MockHttpServletResponse removed = send(keysRequest("POST", "security-keys/remove",
            "{\"keyId\":\"" + KEY_ID.toString().toUpperCase(java.util.Locale.ROOT) + "\",\"name\":\"Office key\"}"));

        assertThat(removed.getStatus()).isEqualTo(200);
        assertThat(removed.getContentAsString()).isEqualTo("{\"available\":true,\"keys\":[{\"id\":\"" + OTHER_KEY_ID
            + "\",\"name\":\"Old laptop\",\"createdAt\":\"2025-03-14T12:00:00Z\",\"usable\":false}]}");
        assertThat(removed.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(removed.getCookies()).isEmpty();
        assertThat(identity.keySteps).containsExactly("remove " + KEY_ID);
        assertThat(identity.keyCallers).containsExactly(SESSION_TOKEN + " " + BROWSER_ADDRESS + " " + USER_AGENT);

        MockHttpServletResponse again = send(keysRequest("POST", "security-keys/remove", "{\"keyId\":\"" + KEY_ID + "\"}"));
        assertThat(again.getStatus()).isEqualTo(404);
        assertThat(again.getContentAsString()).isEqualTo("{\"error\":\"KEY_NOT_FOUND\"}");
    }

    /** Whatever is not the id of a key is sent to Identity as no key, which Identity refuses. */
    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"keyId\":\"\"}", "{\"keyId\":\" \"}", "{\"keyId\":\"not-a-uuid\"}",
        "{\"keyId\":\"ID0\"}", "{\"keyId\":\" ID\"}", "{\"keyId\":\"ID \"}", "{\"keyId\":\"{ID}\"}",
        "{\"keyId\":\"urn:uuid:ID\"}", "{\"keyId\":7}", "{\"keyId\":[\"ID\"]}", "{\"keyId\":{\"id\":\"ID\"}}",
        "{\"keyId\":null}", "{\"id\":\"ID\"}", "{\"KeyId\":\"ID\"}", "{\"name\":\"Office key\"}"})
    void should_NameNoKey_when_ThePageSendsNoneThatIsAnId(String body) throws Exception {
        MockHttpServletResponse refused = send(keysRequest("POST", "security-keys/remove",
            body.replace("ID", KEY_ID.toString())));

        assertThat(refused.getStatus()).isEqualTo(404);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"KEY_NOT_FOUND\"}");
        assertThat(identity.keySteps).containsExactly("remove null");
        assertThat(identity.keys).hasSize(2);
    }

    /**
     * The steps on the user's keys take what the other account steps take: the list is read with a GET, every change
     * is a POST with a JSON body, and nothing else reaches Identity.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "POST   | security-keys                      | application/json | {}  | 405 | METHOD_NOT_ALLOWED",
        "GET    | security-keys/registration-options | application/json | {}  | 405 | METHOD_NOT_ALLOWED",
        "GET    | security-keys/register             | application/json | {}  | 405 | METHOD_NOT_ALLOWED",
        "GET    | security-keys/remove               | application/json | {}  | 405 | METHOD_NOT_ALLOWED",
        "PUT    | security-keys/register             | application/json | {}  | 405 | METHOD_NOT_ALLOWED",
        "DELETE | security-keys/remove               | application/json | {}  | 405 | METHOD_NOT_ALLOWED",
        "PATCH  | security-keys/remove               | application/json | {}  | 405 | METHOD_NOT_ALLOWED",
        "HEAD   | security-keys/registration-options | application/json | {}  | 405 | METHOD_NOT_ALLOWED",
        "POST   | security-keys/registration-options | text/plain       | {}  | 415 | JSON_REQUIRED",
        "POST   | security-keys/registration-options |                  | {}  | 415 | JSON_REQUIRED",
        "POST   | security-keys/register | application/x-www-form-urlencoded | name=a&credential=b | 415 | JSON_REQUIRED",
        "POST   | security-keys/register             | multipart/form-data | {} | 415 | JSON_REQUIRED",
        "POST   | security-keys/register             | text/json        | {}  | 415 | JSON_REQUIRED",
        "POST   | security-keys/remove               | text/plain       | {\"keyId\":\"x\"} | 415 | JSON_REQUIRED",
        "POST   | security-keys/remove               |                  | {\"keyId\":\"x\"} | 415 | JSON_REQUIRED",
        "POST   | security-keys/registration-options | application/json | []  | 400 | INVALID_REQUEST",
        "POST   | security-keys/register             | application/json | name=a&credential=b | 400 | INVALID_REQUEST",
        "POST   | security-keys/register             | application/json | [\"name\",\"credential\"] | 400 | INVALID_REQUEST",
        "POST   | security-keys/remove               | application/json | [\"x\"] | 400 | INVALID_REQUEST",
        "POST   | security-keys/remove               | application/json | keyId=x | 400 | INVALID_REQUEST",
        "POST   | security-keys/                     | application/json | {}  | 404 | NOT_FOUND",
        "GET    | security-keys/                     | application/json | {}  | 404 | NOT_FOUND",
        "POST   | security-keys/other                | application/json | {}  | 404 | NOT_FOUND",
        "POST   | security-keys/add                  | application/json | {}  | 404 | NOT_FOUND",
        "POST   | security-keys/register/            | application/json | {}  | 404 | NOT_FOUND",
        "POST   | security-keys/registration-options/x | application/json | {} | 404 | NOT_FOUND",
        "POST   | security-keys/remove/x             | application/json | {}  | 404 | NOT_FOUND",
        "DELETE | security-keys/x                    | application/json | {}  | 404 | NOT_FOUND",
        "POST   | security-key                       | application/json | {}  | 404 | NOT_FOUND",
        "GET    | security-key                       | application/json | {}  | 404 | NOT_FOUND",
        "GET    | Security-Keys                      | application/json | {}  | 404 | NOT_FOUND",
        "POST   | security-keys/Register             | application/json | {}  | 404 | NOT_FOUND",
        "POST   | passkeys/register                  | application/json | {}  | 404 | NOT_FOUND"
    })
    void should_RefuseSecurityKeysRequestsThatAreNotItsOwnJsonSteps(
        String method, String step, String contentType, String body, int status, String error
    ) throws Exception {
        MockHttpServletRequest request = keysRequest(method, step, body);
        request.setContentType(contentType);

        MockHttpServletResponse refused = send(request);

        assertThat(refused.getStatus()).isEqualTo(status);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"" + error + "\"}");
        assertThat(refused.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(refused.getCookies()).isEmpty();
        assertThat(identity.keySteps).isEmpty();
        assertThat(identity.keys).hasSize(2);
    }

    /**
     * Adding or removing a key changes who can sign in, so another site that makes a browser send the step, with the
     * user's session cookie, is refused before Identity hears of it. The application's own page is not.
     */
    @ParameterizedTest
    @ValueSource(strings = {"security-keys/registration-options", "security-keys/register", "security-keys/remove"})
    void should_RefuseSecurityKeysSteps_when_AnotherSiteSendsThem(String step) throws Exception {
        String body = "{\"name\":\"Desk key\",\"credential\":" + quoted(NEW_CREDENTIAL) + ",\"keyId\":\"" + KEY_ID + "\"}";
        for (String[] header : new String[][] {
            {"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"}, {"Origin", "https://evil.example"},
            {"Origin", "null"}, {"Origin", "http://lista.velode.io"}, {"Origin", "https://lista.velode.io.evil.example"},
            {"Origin", "https://lista.velode.io:8443"}
        }) {
            MockHttpServletRequest forged = keysRequest("POST", step, body);
            forged.addHeader(header[0], header[1]);

            MockHttpServletResponse refused = send(forged);

            assertThat(refused.getStatus()).as(header[1]).isEqualTo(403);
            assertThat(refused.getContentAsString()).as(header[1]).isEqualTo("{\"error\":\"CROSS_ORIGIN\"}");
            assertThat(refused.getCookies()).as(header[1]).isEmpty();
        }
        // A site that names itself is refused whatever the browser says of where the request came from.
        MockHttpServletRequest mixed = keysRequest("POST", step, body);
        mixed.addHeader("Sec-Fetch-Site", "same-origin");
        mixed.addHeader("Origin", "https://evil.example");
        assertThat(send(mixed).getStatus()).isEqualTo(403);
        assertThat(identity.keySteps).isEmpty();
        assertThat(identity.keys).hasSize(2);

        MockHttpServletRequest own = keysRequest("POST", step, body);
        own.addHeader("Sec-Fetch-Site", "same-origin");
        own.addHeader("Origin", APP_ORIGIN);
        assertThat(send(own).getStatus()).isEqualTo(200);
        assertThat(identity.keySteps).hasSize(1);
    }

    /**
     * Identity's refusals keep their meaning for the settings page: a sign-in that is not recent is the user's to
     * repeat, a wrong name or credential the page's to fix, an ended session is neither, and anything the connector
     * does not know is Identity being unavailable.
     */
    @ParameterizedTest
    @CsvSource({
        "RECENT_AUTHENTICATION_REQUIRED, 403",
        "KEY_NOT_FOUND, 404",
        "ALREADY_REGISTERED, 409",
        "TOO_MANY_KEYS, 409",
        "ADMIN_FACTOR_REQUIRED, 409",
        "INVALID_CREDENTIAL, 400",
        "INVALID_NAME, 400",
        "SECURITY_KEYS_UNAVAILABLE, 400",
        "SIGNED_OUT, 401",
        "INVALID_SESSION, 401",
        "LOCKED, 423",
        "RATE_LIMITED, 429",
        "NOT_CONNECTED, 503",
        "ACCOUNT_FAILED, 503",
        "Not Found, 503",
        "SOMETHING_NEW, 503"
    })
    void should_AnswerIdentitysRefusalsOfSecurityKeysStepsWithTheirStatus(String error, int status) throws Exception {
        identity.keysError = error;

        for (MockHttpServletRequest request : keysRequests()) {
            MockHttpServletResponse refused = send(request);

            assertThat(refused.getStatus()).as(request.getRequestURI()).isEqualTo(status);
            assertThat(refused.getContentAsString()).as(request.getRequestURI()).isEqualTo("{\"error\":\"" + error + "\"}");
            assertThat(json(refused)).containsOnlyKeys("error");
            assertThat(refused.getHeader("Cache-Control")).isEqualTo("no-store");
            assertThat(refused.getCookies()).isEmpty();
        }
        assertThat(identity.keySteps).hasSize(4);
    }

    /** Nobody's keys are listed or changed for a browser without a session of this application. */
    @Test
    void should_AnswerSignedOut_when_ASecurityKeysStepCarriesNoSession() throws Exception {
        for (MockHttpServletRequest request : keysRequests()) {
            request.setCookies(new Cookie("another", SESSION_TOKEN), flowCookie(FLOW));

            MockHttpServletResponse refused = send(request);

            assertThat(refused.getStatus()).as(request.getRequestURI()).isEqualTo(401);
            assertThat(refused.getContentAsString()).as(request.getRequestURI()).isEqualTo("{\"error\":\"SIGNED_OUT\"}");
            assertThat(refused.getCookies()).isEmpty();
        }
        assertThat(identity.keys).hasSize(2);
    }

    /** Identity out of reach is told apart from its refusals, so the page can ask the user to try again. */
    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2, 3})
    void should_AnswerUnavailable_when_IdentityCannotBeReachedForASecurityKeysStep(int step) throws Exception {
        identity.outOfReach = true;

        MockHttpServletResponse unavailable = send(keysRequests().get(step));

        assertThat(unavailable.getStatus()).isEqualTo(503);
        assertThat(unavailable.getContentAsString()).isEqualTo("{\"error\":\"IDENTITY_UNAVAILABLE\"}");
        assertThat(unavailable.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(unavailable.getCookies()).isEmpty();
        assertThat(identity.keySteps).hasSize(1);
    }

    /**
     * The key a browser created is larger than anything a user types, so the step that carries it takes up to 32 KB.
     * Every other account step, asking for a new key's options and removing a key among them, still takes 8 KB at
     * most, to the byte.
     */
    @ParameterizedTest
    @CsvSource({
        "security-keys/registration-options, 8192, true", "security-keys/registration-options, 8193, false",
        "security-keys/registration-options, 32768, false",
        "security-keys/remove, 8192, true", "security-keys/remove, 8193, false", "security-keys/remove, 32768, false",
        "security-keys/register, 8192, true", "security-keys/register, 8193, true",
        "security-keys/register, 32768, true", "security-keys/register, 32769, false",
        "security-keys/register, 65536, false",
        "authenticator/setup, 8192, true", "authenticator/setup, 8193, false", "authenticator/setup, 32768, false",
        "authenticator/disable, 8193, false", "authenticator/confirm, 8193, false"
    })
    void should_TakeBodiesUpToTheLimitOfTheirAccountStep(String step, int bytes, boolean taken) throws Exception {
        String fields = switch (step) {
            case "security-keys/register" -> "\"name\":\"Desk key\",\"credential\":" + quoted(NEW_CREDENTIAL) + ",";
            case "security-keys/remove" -> "\"keyId\":\"" + KEY_ID + "\",";
            default -> "";
        };
        String open = "{" + fields + "\"padding\":\"";
        MockHttpServletRequest request = keysRequest("POST", step, open + "a".repeat(bytes - open.length() - 2) + "\"}");
        request.setCookies(new Cookie(VelodeIdentity.ACCESS_COOKIE, SESSION_TOKEN),
            new Cookie(SETUP_COOKIE, StubIdentity.SETUP_ID + "." + StubIdentity.MANUAL_KEY));
        assertThat(request.getContentLength()).isEqualTo(bytes);

        MockHttpServletResponse answered = send(request);

        if (taken) {
            assertThat(answered.getStatus()).isEqualTo(200);
            assertThat(json(answered)).doesNotContainKey("error");
            assertThat(identity.keySteps).hasSize(step.startsWith("security-keys") ? 1 : 0);
        } else {
            assertThat(answered.getStatus()).isEqualTo(400);
            assertThat(answered.getContentAsString()).isEqualTo("{\"error\":\"INVALID_REQUEST\"}");
            assertThat(answered.getCookies()).isEmpty();
            assertThat(identity.keySteps).isEmpty();
            assertThat(identity.confirmed).isEmpty();
        }
    }

    /** The limit counts bytes, as they travel, not the characters they spell. */
    @Test
    void should_CountTheBytesOfANewKeyNotItsCharacters() throws Exception {
        String open = "{\"name\":\"Desk key\",\"credential\":" + quoted(NEW_CREDENTIAL) + ",\"padding\":\"";
        // 16 384 characters of two bytes each fill the 32 KB alone.
        String body = open + "é".repeat(16384) + "\"}";
        assertThat(body.length()).isLessThan(32768);
        assertThat(body.getBytes(StandardCharsets.UTF_8).length).isGreaterThan(32768);

        MockHttpServletResponse refused = send(keysRequest("POST", "security-keys/register", body));

        assertThat(refused.getStatus()).isEqualTo(400);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"INVALID_REQUEST\"}");
        assertThat(identity.keySteps).isEmpty();
    }

    /**
     * A user names a key as they please, and the options are JSON text inside a JSON answer: whatever either holds,
     * quotes, backslashes, control characters and other alphabets included, each answer stays one JSON object and the
     * page reads back the very same text.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "{\"challenge\":\"a\\\"b\",\"rp\":{\"id\":\"velode.io\"},\"extensions\":{\"appid\":\"https:\\/\\/velode.io\"}}",
        "\"", "\\", "\\\"", "\\\\\"", "\"}", "\"}]}", "\",\"usable\":false,\"x\":\"",
        "\"}],\"available\":false,\"keys\":[{\"name\":\"", "C:\\keys\\new \\u0041 \\n \\",
        "line\nbreak\rreturn\ttab\bbackspace\fform feed",
        "\u0001\u0002\u001e\u001f\u007f",
        "café ñ 中 😀 Ключ",
        "</script><!-- ]]> ' & <",
        "null", "true", "[]", "{}", "", " "
    })
    void should_AnswerValidJson_when_AKeysNameOrTheOptionsHoldQuotesBackslashesOrControlCharacters(String text)
        throws Exception {
        identity.keys = List.of(new SecurityKey(KEY_ID, text, KEY_CREATED, KEY_USED, true),
            new SecurityKey(OTHER_KEY_ID, text, OLD_KEY_CREATED, null, false));
        identity.registrationOptions = text;

        MockHttpServletResponse listed = send(keysRequest("GET", "security-keys", null));
        MockHttpServletResponse offered = send(keysRequest("POST", "security-keys/registration-options", "{}"));
        MockHttpServletResponse added = send(keysRequest("POST", "security-keys/register",
            "{\"name\":" + quoted(text) + ",\"credential\":" + quoted(NEW_CREDENTIAL) + "}"));
        MockHttpServletResponse removed = send(keysRequest("POST", "security-keys/remove", "{\"keyId\":\"" + KEY_ID + "\"}"));

        assertThat(listed.getStatus()).isEqualTo(200);
        assertThat(json(listed)).containsOnlyKeys("available", "keys").containsEntry("available", true);
        assertThat(keysOf(listed)).containsExactly(
            Map.of("id", KEY_ID.toString(), "name", text, "createdAt", KEY_CREATED.toString(),
                "lastUsedAt", KEY_USED.toString(), "usable", true),
            Map.of("id", OTHER_KEY_ID.toString(), "name", text, "createdAt", OLD_KEY_CREATED.toString(), "usable", false));
        assertThat(offered.getStatus()).isEqualTo(200);
        assertThat(json(offered)).containsOnlyKeys("options").containsEntry("options", text);
        assertThat(added.getStatus()).isEqualTo(200);
        assertThat(identity.keySteps).contains("register " + text + " " + NEW_CREDENTIAL);
        assertThat(keysOf(added)).extracting(key -> key.get("name")).containsExactly(text, text, text);
        assertThat(removed.getStatus()).isEqualTo(200);
        assertThat(keysOf(removed)).extracting(key -> key.get("name")).containsExactly(text, text);
        for (MockHttpServletResponse answer : List.of(listed, offered, added, removed)) {
            // No control character JSON forbids travels as it is.
            assertThat(answer.getContentAsString(StandardCharsets.UTF_8).chars()).noneMatch(character -> character < 0x20);
        }
    }

    /**
     * A provider that returns with a form, as Apple does, posts it from its own site, where the flow cookie does not
     * follow. The browser is sent back to the same address with a GET, carrying the form's state and code and
     * nothing else of it; that GET, which the cookie does follow, is what finishes the sign-in.
     */
    @Test
    void should_SendTheBrowserBackWithAGet_when_AProviderReturnsWithAForm() throws Exception {
        Cookie flow = startedFlow("/calendar");
        MockHttpServletRequest form = oauthForm("state", "state-1", "code", "done-code",
            "user", "{\"name\":{\"firstName\":\"Ada\",\"lastName\":\"Lovelace\"},\"email\":\"user@velode.io\"}",
            "id_token", "the-providers-identity-token");

        MockHttpServletResponse sentBack = send(form);

        assertThat(sentBack.getStatus()).isEqualTo(303);
        assertThat(sentBack.getHeader("Location")).isEqualTo("/velode-identity/oauth/callback?state=state-1&code=done-code");
        assertThat(sentBack.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(sentBack.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(sentBack.getContentAsString()).isEmpty();
        assertThat(sentBack.getCookies()).isEmpty();
        assertThat(identity.oauthCallbacks).isEmpty();
        assertThat(identity.oauthStarts).hasSize(1);
        assertThat(identity.steps).isEmpty();

        MockHttpServletResponse signedIn = send(followed(sentBack, flow));

        assertThat(signedIn.getStatus()).isEqualTo(303);
        assertThat(signedIn.getHeader("Location")).isEqualTo("/calendar");
        assertSignedIn(signedIn);
        assertThat(identity.oauthCallbacks).containsExactly("state-1 done-code null null 127.0.0.1 null");
    }

    /**
     * Nothing is decided by the form itself: even from a browser that does send the flow cookie with it, it asks
     * Identity nothing, signs nobody in and leaves the flow as it was for the GET that follows.
     */
    @Test
    void should_DecideNothing_when_AProviderFormComesWithTheFlowCookie() throws Exception {
        Cookie flow = startedFlow("/calendar");
        MockHttpServletRequest form = oauthForm("state", "state-1", "code", "done-code");
        form.setCookies(flow, new Cookie(VelodeIdentity.ACCESS_COOKIE, "stale-token"));

        MockHttpServletResponse sentBack = send(sharing, form);

        assertThat(sentBack.getStatus()).isEqualTo(303);
        assertThat(sentBack.getHeader("Location")).isEqualTo("/velode-identity/oauth/callback?state=state-1&code=done-code");
        assertThat(sentBack.getCookies()).isEmpty();
        assertThat(identity.oauthCallbacks).isEmpty();
        assertThat(identity.shared).isEmpty();
        assertThat(identity.signedOut).isEmpty();
    }

    /**
     * Of a provider's form only its state, its code and its error go on to the address, in that order and each
     * written so that the address holds it whole: whatever a value holds, it is one parameter and the GET that
     * follows reads it back as it was posted.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "state-1 | done-code |  | ?state=state-1&code=done-code",
        "state-1 |  | access_denied | ?state=state-1&error=access_denied",
        " | done-code |  | ?code=done-code",
        " |  | user_cancelled_authorize | ?error=user_cancelled_authorize",
        "state-1 |  |  | ?state=state-1",
        "s | c | e | ?state=s&code=c&error=e",
        "a b&c=d/e+f%20 | x?y#z | <script>alert(1)</script> | ?state=a+b%26c%3Dd%2Fe%2Bf%2520&code=x%3Fy%23z&error=%3Cscript%3Ealert%281%29%3C%2Fscript%3E",
        "s&code=forged | c&state=forged&error=x | e&returnTo=//evil.example | ?state=s%26code%3Dforged&code=c%26state%3Dforged%26error%3Dx&error=e%26returnTo%3D%2F%2Fevil.example",
        "AZaz09-._* | ~!() | ;,:@$ | ?state=AZaz09-._*&code=%7E%21%28%29&error=%3B%2C%3A%40%24",
        "café 中 | \"quoted\" | back\\slash | ?state=caf%C3%A9+%E4%B8%AD&code=%22quoted%22&error=back%5Cslash"
    })
    void should_CarryOnlyTheStateTheCodeAndTheErrorOfAProviderForm(String state, String code, String error, String query)
        throws Exception {
        MockHttpServletRequest form = oauthForm("error", error, "id_token", "eyJ.eyJ.c2ln", "code", code,
            "user", "{\"email\":\"user@velode.io\"}", "state", state, "iss", "https://appleid.apple.com",
            "returnTo", "/elsewhere", "error_description", "The user cancelled", "session_state", "abc",
            "velode_identity_flow", FLOW.id() + "." + FLOW.secret());

        MockHttpServletResponse sentBack = send(form);

        assertThat(sentBack.getStatus()).isEqualTo(303);
        assertThat(sentBack.getHeader("Location")).isEqualTo(VelodeIdentity.OAUTH_CALLBACK_PATH + query);
        assertThat(sentBack.getCookies()).isEmpty();
        MockHttpServletRequest followed = followed(sentBack);
        assertThat(followed.getRequestURI()).isEqualTo(VelodeIdentity.OAUTH_CALLBACK_PATH);
        assertThat(followed.getParameter("state")).isEqualTo(state);
        assertThat(followed.getParameter("code")).isEqualTo(code);
        assertThat(followed.getParameter("error")).isEqualTo(error);
        assertThat(followed.getParameterMap().keySet()).isSubsetOf("state", "code", "error");
        assertThat(identity.oauthCallbacks).isEmpty();
    }

    /** No line break a form holds reaches the answer's headers: it travels inside its parameter, encoded. */
    @Test
    void should_KeepLineBreaksOfAProviderFormInsideTheirParameter() throws Exception {
        MockHttpServletResponse sentBack = send(oauthForm("state", "state-1\r\nSet-Cookie: injected=1",
            "code", "done\ncode\u0000", "error", "\t"));

        assertThat(sentBack.getStatus()).isEqualTo(303);
        assertThat(sentBack.getHeader("Location")).isEqualTo(VelodeIdentity.OAUTH_CALLBACK_PATH
            + "?state=state-1%0D%0ASet-Cookie%3A+injected%3D1&code=done%0Acode%00&error=%09");
        assertThat(sentBack.getHeaderNames()).doesNotContain("Set-Cookie");
        assertThat(sentBack.getCookies()).isEmpty();
    }

    /**
     * Each of the three travels only while it fits an address: 2048 characters at most, counted as characters. A
     * longer one is left out, and the others still go on.
     */
    @ParameterizedTest
    @ValueSource(strings = {"state", "code", "error"})
    void should_CarryAFormParameterOfUpTo2048CharactersAndNoLonger(String name) throws Exception {
        String longest = "a".repeat(2048);
        String other = "state".equals(name) ? "code" : "state";

        MockHttpServletResponse carried = send(oauthForm(name, longest));
        MockHttpServletResponse wide = send(oauthForm(name, "é".repeat(2048)));
        MockHttpServletResponse dropped = send(oauthForm(name, longest + "a", other, "kept"));
        MockHttpServletResponse nothing = send(oauthForm(name, longest + "a"));

        assertThat(carried.getStatus()).isEqualTo(303);
        assertThat(carried.getHeader("Location"))
            .isEqualTo(VelodeIdentity.OAUTH_CALLBACK_PATH + "?" + name + "=" + longest);
        assertThat(carried.getCookies()).isEmpty();
        assertThat(wide.getHeader("Location"))
            .isEqualTo(VelodeIdentity.OAUTH_CALLBACK_PATH + "?" + name + "=" + "%C3%A9".repeat(2048));
        assertThat(dropped.getStatus()).isEqualTo(303);
        assertThat(dropped.getHeader("Location")).isEqualTo(VelodeIdentity.OAUTH_CALLBACK_PATH + "?" + other + "=kept");
        assertThat(dropped.getCookies()).isEmpty();
        assertThat(nothing.getStatus()).isEqualTo(303);
        assertThat(nothing.getHeader("Location")).isEqualTo("/sign-in?error=LOGIN_FAILED");
        assertFlowEnded(nothing);
        assertThat(identity.oauthCallbacks).isEmpty();
    }

    /**
     * A form that carries none of the three is no provider's return: the browser is sent to the sign-in page with
     * the flow ended, and Identity is asked nothing.
     */
    @Test
    void should_EndTheFlowAndSaySignInFailed_when_AProviderFormCarriesNothingToGoOnWith() throws Exception {
        List<MockHttpServletRequest> forms = List.of(
            oauthForm(),
            oauthForm("state", "", "code", "", "error", ""),
            oauthForm("user", "{\"email\":\"user@velode.io\"}", "id_token", "eyJ.eyJ.c2ln"),
            oauthForm("State", "state-1", "CODE", "done-code", "Error", "access_denied"),
            oauthForm("iss", "https://appleid.apple.com", "returnTo", "/calendar"),
            oauthForm("state", "s".repeat(2049), "code", "c".repeat(4096), "error", "e".repeat(2049)));
        for (MockHttpServletRequest form : forms) {
            form.setCookies(startedFlow("/calendar"));

            MockHttpServletResponse failed = send(form);

            assertThat(failed.getStatus()).isEqualTo(303);
            assertThat(failed.getHeader("Location")).isEqualTo("/sign-in?error=LOGIN_FAILED");
            assertThat(failed.getHeader("Cache-Control")).isEqualTo("no-store");
            assertThat(failed.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
            assertThat(failed.getContentAsString()).isEmpty();
            assertFlowEnded(failed);
            assertThat(failed.getCookies()).hasSize(1);
        }
        assertThat(identity.oauthCallbacks).isEmpty();
    }

    /** Only a form is taken as one: a POST of any other kind carries nothing on, whatever parameters it has. */
    @ParameterizedTest
    @ValueSource(strings = {"application/json", "text/plain", "multipart/form-data; boundary=x", "text/html",
        "application/xml", "application/x-www-form", "x-www-form-urlencoded", "NONE"})
    void should_EndTheFlowAndSaySignInFailed_when_AProviderPostIsNotAForm(String contentType) throws Exception {
        MockHttpServletRequest posted = oauthForm("state", "state-1", "code", "done-code");
        posted.setContentType("NONE".equals(contentType) ? null : contentType);
        posted.setCookies(startedFlow("/calendar"));

        MockHttpServletResponse failed = send(posted);

        assertThat(failed.getStatus()).isEqualTo(303);
        assertThat(failed.getHeader("Location")).isEqualTo("/sign-in?error=LOGIN_FAILED");
        assertThat(failed.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(failed.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertFlowEnded(failed);
        assertThat(failed.getCookies()).hasSize(1);
        assertThat(identity.oauthCallbacks).isEmpty();
    }

    /** A form is one however its content type is spelled and whatever character set it names. */
    @ParameterizedTest
    @ValueSource(strings = {"application/x-www-form-urlencoded", "application/x-www-form-urlencoded; charset=UTF-8",
        "application/x-www-form-urlencoded;charset=utf-8", "APPLICATION/X-WWW-FORM-URLENCODED",
        "Application/X-WWW-Form-Urlencoded; Charset=ISO-8859-1"})
    void should_TakeAProviderForm_when_ItsContentTypeIsSpelledAnotherWay(String contentType) throws Exception {
        MockHttpServletRequest form = oauthForm("state", "state-1", "code", "done-code");
        form.setContentType(contentType);

        MockHttpServletResponse sentBack = send(form);

        assertThat(sentBack.getStatus()).isEqualTo(303);
        assertThat(sentBack.getHeader("Location")).isEqualTo("/velode-identity/oauth/callback?state=state-1&code=done-code");
        assertThat(sentBack.getCookies()).isEmpty();
    }

    /** An application served below a context path is sent back to its own callback, and to its own sign-in page. */
    @Test
    void should_KeepContextPath_when_AProviderReturnsWithAForm() throws Exception {
        MockHttpServletResponse sentBack = send(under("/lista", oauthForm("state", "state-1", "code", "done-code")));
        MockHttpServletResponse failed = send(under("/lista", oauthForm("user", "{}")));

        assertThat(sentBack.getStatus()).isEqualTo(303);
        assertThat(sentBack.getHeader("Location"))
            .isEqualTo("/lista/velode-identity/oauth/callback?state=state-1&code=done-code");
        assertThat(failed.getStatus()).isEqualTo(303);
        assertThat(failed.getHeader("Location")).isEqualTo("/lista/sign-in?error=LOGIN_FAILED");
        assertThat(failed.getCookie(FLOW_COOKIE).getPath()).isEqualTo("/lista");
        assertFlowEnded(failed);

        MockHttpServletRequest callback = followed(sentBack, startedFlow("/calendar"));
        assertThat(callback.getRequestURI()).isEqualTo("/lista" + VelodeIdentity.OAUTH_CALLBACK_PATH);
        callback.setContextPath("/lista");
        MockHttpServletResponse signedIn = send(callback);
        assertThat(signedIn.getHeader("Location")).isEqualTo("/lista/calendar");
        assertThat(signedIn.getCookie(VelodeIdentity.ACCESS_COOKIE).getPath()).isEqualTo("/lista");
    }

    /**
     * The sign-in a step of the page finishes is shared under the domain the application names: Identity is asked
     * with the session just issued and the browser, and its token goes in a cookie of the domain that scripts
     * cannot read, that only travels over HTTPS and that lasts as long as the shared sign-in.
     */
    @ParameterizedTest
    @ValueSource(strings = {"code", "totp", "security-key", "passkey"})
    void should_ShareTheSignInUnderTheDomain_when_AStepOfThePageFinishesIt(String step) throws Exception {
        // The emailed code finishes the sign-in of an account without a second factor.
        identity.secondFactor = StubIdentity.done();

        MockHttpServletResponse done = send(sharing, flowStep(step, finishing(step), flowCookie(flowOf(step))));

        assertThat(done.getStatus()).isEqualTo(200);
        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertSignedIn(done);
        assertShared(done.getCookie(SSO_COOKIE));
        assertThat(done.getCookies()).hasSize(4);
        assertThat(identity.shared).containsExactly(SESSION_TOKEN + " " + BROWSER_ADDRESS + " " + USER_AGENT);
        assertThat(identity.traded).isEmpty();
    }

    /** A provider's return that finishes the sign-in shares it the same way, on its way to where it started. */
    @Test
    void should_ShareTheSignInUnderTheDomain_when_AProviderReturnsADoneSignIn() throws Exception {
        MockHttpServletRequest callback = oauthCallback(startedFlow("/calendar"), "done-code");
        callback.setRemoteAddr(BROWSER_ADDRESS);
        callback.addHeader("User-Agent", USER_AGENT);

        MockHttpServletResponse signedIn = send(sharing, callback);

        assertThat(signedIn.getStatus()).isEqualTo(303);
        assertThat(signedIn.getHeader("Location")).isEqualTo("/calendar");
        assertSignedIn(signedIn);
        assertShared(signedIn.getCookie(SSO_COOKIE));
        assertThat(signedIn.getCookies()).hasSize(4);
        assertThat(identity.shared).containsExactly(SESSION_TOKEN + " " + BROWSER_ADDRESS + " " + USER_AGENT);
    }

    /**
     * The session is this application's, below its context path; the shared sign-in is the domain's, so its cookie
     * is for every path of every host under it.
     */
    @Test
    void should_KeepTheSharedSignInForTheWholeDomain_when_TheApplicationIsServedBelowAContextPath() throws Exception {
        MockHttpServletRequest code = under("/lista", flowStep("totp", "{\"code\":\"123456\"}", flowCookie(FLOW)));
        MockHttpServletRequest callback = under("/lista", oauthCallback(startedFlow("/calendar"), "done-code"));
        MockHttpServletRequest signOut = under("/lista", signOut());

        for (MockHttpServletResponse signedIn : List.of(send(sharing, code), send(sharing, callback))) {
            assertThat(signedIn.getCookie(VelodeIdentity.ACCESS_COOKIE).getPath()).isEqualTo("/lista");
            assertThat(signedIn.getCookie(FLOW_COOKIE).getPath()).isEqualTo("/lista");
            assertShared(signedIn.getCookie(SSO_COOKIE));
            assertThat(signedIn.getCookie(SSO_COOKIE).getPath()).isEqualTo("/");
        }
        MockHttpServletResponse signedOut = send(sharing, signOut);
        assertThat(signedOut.getHeader("Location")).isEqualTo("/lista/");
        assertThat(signedOut.getCookie(VelodeIdentity.ACCESS_COOKIE).getPath()).isEqualTo("/lista");
        assertDropped(signedOut.getCookie(SSO_COOKIE));
    }

    /** The cookie of the domain lasts until the shared sign-in ends, which is not when the session does. */
    @Test
    void should_KeepTheCookieOfTheDomainUntilTheSharedSignInEnds() throws Exception {
        identity.sharedSignIn = new SharedSignIn("-_".repeat(128), Instant.now().plus(Duration.ofMinutes(10)));

        MockHttpServletResponse done = send(sharing, flowStep("totp", "{\"code\":\"123456\"}", flowCookie(FLOW)));

        Cookie shared = done.getCookie(SSO_COOKIE);
        assertThat(shared.getValue()).isEqualTo("-_".repeat(128));
        assertThat(shared.getMaxAge()).isBetween(595, 600);
        assertThat(shared.getDomain()).isEqualTo(SSO_DOMAIN);
        assertThat(shared.getPath()).isEqualTo("/");
        assertThat(shared.isHttpOnly()).isTrue();
        assertThat(shared.getSecure()).isTrue();
        assertThat(shared.getAttribute("SameSite")).isEqualTo("Lax");
        assertThat(done.getCookie(VelodeIdentity.ACCESS_COOKIE).getMaxAge()).isGreaterThan(600);
        assertThat(done.getCookie(VelodeIdentity.ACCESS_COOKIE).getDomain()).isNull();
        assertThat(done.getHeaders("Set-Cookie")).filteredOn(header -> header.startsWith(SSO_COOKIE + "="))
            .singleElement().asString().contains("Domain=velode.io", "Path=/", "Secure", "HttpOnly", "Max-Age=");

        // A shared sign-in that is already over when its answer arrives is a cookie that ends at once, never one
        // that outlives the browser's session.
        identity.sharedSignIn = new SharedSignIn(SSO_TOKEN, Instant.now().minus(Duration.ofMinutes(1)));
        MockHttpServletResponse late = send(sharing, flowStep("totp", "{\"code\":\"123456\"}", flowCookie(FLOW)));
        assertThat(late.getCookie(SSO_COOKIE).getMaxAge()).isZero();
        assertSignedIn(late);
    }

    /**
     * The user is signed in to this application whatever becomes of sharing it: when Identity declines, or cannot be
     * reached for it, the sign-in is done all the same and the domain gets no cookie.
     */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void should_SignInWithoutACookieOfTheDomain_when_IdentityDeclinesToShareOrCannotBeReached(boolean unreachable)
        throws Exception {
        identity.sharedSignIn = null;
        identity.sharingOutOfReach = unreachable;
        identity.secondFactor = StubIdentity.done();

        for (String step : List.of("code", "totp", "security-key", "passkey")) {
            MockHttpServletResponse done = send(sharing, flowStep(step, finishing(step), flowCookie(flowOf(step))));

            assertThat(done.getStatus()).as(step).isEqualTo(200);
            assertThat(done.getContentAsString()).as(step).isEqualTo("{\"next\":\"DONE\"}");
            assertSignedIn(done);
            assertThat(done.getCookie(SSO_COOKIE)).as(step).isNull();
            assertThat(done.getCookies()).as(step).hasSize(3);
        }
        MockHttpServletResponse returned = send(sharing, oauthCallback(startedFlow("/calendar"), "done-code"));
        assertThat(returned.getStatus()).isEqualTo(303);
        assertThat(returned.getHeader("Location")).isEqualTo("/calendar");
        assertSignedIn(returned);
        assertThat(returned.getCookie(SSO_COOKIE)).isNull();
        assertThat(identity.shared).hasSize(5);
    }

    /** An application that names no domain shares nothing: Identity is not asked and no cookie of a domain is set. */
    @Test
    void should_AskIdentityToShareNothing_when_TheApplicationNamesNoDomain() throws Exception {
        identity.secondFactor = StubIdentity.done();

        for (VelodeIdentityFilter unshared : List.of(filter,
            new VelodeIdentityFilter(identity, APP_ORIGIN, "/sign-in", "/", null))) {
            for (String step : List.of("code", "totp", "security-key", "passkey")) {
                MockHttpServletResponse done = send(unshared, flowStep(step, finishing(step), flowCookie(flowOf(step))));

                assertThat(done.getContentAsString()).as(step).isEqualTo("{\"next\":\"DONE\"}");
                assertSignedIn(done);
                assertThat(done.getCookies()).as(step).hasSize(3);
            }
            MockHttpServletResponse returned = send(unshared, oauthCallback(startedFlow("/calendar"), "done-code"));
            assertThat(returned.getHeader("Location")).isEqualTo("/calendar");
            assertSignedIn(returned);
            assertThat(returned.getCookies()).hasSize(3);
        }
        assertThat(identity.shared).isEmpty();
    }

    /** There is no sign-in to share until one is done: no step that goes on, starts or fails asks Identity for it. */
    @Test
    void should_ShareNothing_when_TheSignInIsNotDoneYetOrFails() throws Exception {
        Cookie flow = flowCookie(FLOW);
        List<MockHttpServletResponse> answers = List.of(
            send(sharing, new MockHttpServletRequest("GET", "/velode-identity/flow/options")),
            send(sharing, flowStep("start", "{\"email\":\"user@velode.io\"}", null)),
            send(sharing, flowStep("resend", "{}", flow)),
            send(sharing, flowStep("code", "{\"code\":\"12345678\"}", flow)),
            send(sharing, flowStep("totp", "{\"code\":\"000000\"}", flow)),
            send(sharing, flowStep("security-key-options", "{}", flow)),
            send(sharing, flowStep("security-key", "{\"credential\":\"{}\"}", flow)),
            send(sharing, flowStep("passkey-options", "{}", null)),
            send(sharing, flowStep("passkey", "{\"credential\":\"{}\"}", flowCookie(PASSKEY_FLOW))),
            send(sharing, oauthStart("{\"provider\":\"google\"}")),
            send(sharing, oauthCallback(startedFlow("/calendar"), "totp-code")),
            send(sharing, oauthCallback(startedFlow("/calendar"), "wrong-code")),
            send(sharing, oauthCallback(startedFlow("/calendar"), "unreachable-code")),
            send(sharing, oauthForm("state", "state-1", "code", "done-code")),
            send(sharing, keysRequest("GET", "security-keys", null)),
            send(sharing, new MockHttpServletRequest("GET", SCRIPT_PATH)));

        assertThat(answers).isNotEmpty().allSatisfy(answer -> {
            assertThat(answer.getCookie(SSO_COOKIE)).isNull();
            assertThat(answer.getCookie(VelodeIdentity.ACCESS_COOKIE)).isNull();
        });
        assertThat(identity.steps).hasSize(8);
        assertThat(identity.shared).isEmpty();
        assertThat(identity.traded).isEmpty();
    }

    /** The shared sign-in is used by following a link, which other sites may send a browser along; nothing else. */
    @ParameterizedTest
    @CsvSource({"POST, ''", "PUT, ''", "DELETE, ''", "PATCH, ''", "HEAD, ''", "OPTIONS, ''", "POST, /lista"})
    void should_RefuseTheSharedSignInAddress_when_ItIsNotAGet(String method, String contextPath) throws Exception {
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletRequest request = under(contextPath, sso("/calendar", sharedCookie()));
        request.setMethod(method);
        request.addHeader("Origin", APP_ORIGIN);
        MockHttpServletResponse refused = new MockHttpServletResponse();

        sharing.doFilter(request, refused, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(refused.getStatus()).isEqualTo(405);
        assertThat(refused.getHeader("Allow")).isEqualTo("GET");
        assertThat(refused.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(refused.getHeader("Location")).isNull();
        assertThat(refused.getCookies()).isEmpty();
        assertThat(identity.traded).isEmpty();
    }

    /**
     * A browser that already has a session of this application goes straight on to where it was headed: the shared
     * sign-in is not asked about, and no cookie changes.
     */
    @Test
    void should_ReturnWithoutUsingTheSharedSignIn_when_TheBrowserIsAlreadySignedIn() throws Exception {
        for (VelodeIdentityFilter served : List.of(sharing, filter)) {
            MockHttpServletResponse returned = send(served, sso("/calendar?view=week", sessionCookie(), sharedCookie()));

            assertThat(returned.getStatus()).isEqualTo(303);
            assertThat(returned.getHeader("Location")).isEqualTo("/calendar?view=week");
            assertThat(returned.getHeader("Cache-Control")).isEqualTo("no-store");
            assertThat(returned.getContentAsString()).isEmpty();
            assertThat(returned.getCookies()).isEmpty();
        }
        assertThat(send(sharing, under("/lista", sso("/calendar", sessionCookie()))).getHeader("Location"))
            .isEqualTo("/lista/calendar");
        assertThat(identity.traded).isEmpty();
        assertThat(identity.shared).isEmpty();
    }

    /**
     * A browser without a session that holds a shared sign-in is signed in with it and sent on: Identity is told the
     * cookie's token and the browser, the session it answers goes in its cookie, and the shared sign-in, which
     * started elsewhere, is neither shared again nor set again.
     */
    @Test
    void should_SignInWithTheSharedSignInAndReturn_when_TheBrowserHoldsOneAndNoSession() throws Exception {
        MockHttpServletResponse entered = send(sharing, sso("/calendar?view=week", new Cookie("another", "value"),
            sharedCookie()));

        assertThat(entered.getStatus()).isEqualTo(303);
        assertThat(entered.getHeader("Location")).isEqualTo("/calendar?view=week");
        assertThat(entered.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(entered.getContentAsString()).isEmpty();
        assertSignedIn(entered);
        assertThat(entered.getCookie(VelodeIdentity.ACCESS_COOKIE).getPath()).isEqualTo("/");
        assertThat(entered.getCookie(SSO_COOKIE)).isNull();
        assertThat(entered.getCookies()).hasSize(3);
        assertThat(identity.traded).containsExactly(SSO_TOKEN + " " + BROWSER_ADDRESS + " " + USER_AGENT);
        assertThat(identity.shared).isEmpty();

        // A session that is no longer anybody's does not stand in the way.
        MockHttpServletResponse again = send(sharing, sso("/calendar",
            new Cookie(VelodeIdentity.ACCESS_COOKIE, "ended-token"), sharedCookie()));
        assertThat(again.getHeader("Location")).isEqualTo("/calendar");
        assertSignedIn(again);
        assertThat(identity.traded).hasSize(2);
        assertThat(identity.shared).isEmpty();
    }

    /** Below a context path the browser lands below it, signed in or not, and the session is the application's. */
    @Test
    void should_KeepContextPath_when_UsingTheSharedSignIn() throws Exception {
        MockHttpServletResponse entered = send(sharing, under("/lista", sso("/calendar", sharedCookie())));
        MockHttpServletResponse ended = send(sharing, under("/lista", sso("/calendar", new Cookie(SSO_COOKIE, "E".repeat(43)))));
        identity.tradeAnswer = new LoginStep(null, null, null, "ACCESS_DENIED");
        MockHttpServletResponse denied = send(sharing, under("/lista", sso("/calendar", sharedCookie())));
        MockHttpServletResponse none = send(sharing, under("/lista", sso("/calendar")));

        assertThat(entered.getHeader("Location")).isEqualTo("/lista/calendar");
        assertThat(entered.getCookie(VelodeIdentity.ACCESS_COOKIE).getPath()).isEqualTo("/lista");
        assertThat(entered.getCookie(FLOW_COOKIE).getPath()).isEqualTo("/lista");
        assertThat(ended.getHeader("Location")).isEqualTo("/lista/sign-in?returnTo=%2Fcalendar");
        assertDropped(ended.getCookie(SSO_COOKIE));
        assertThat(denied.getHeader("Location")).isEqualTo("/lista/sign-in?returnTo=%2Fcalendar&error=ACCESS_DENIED");
        assertThat(none.getHeader("Location")).isEqualTo("/lista/sign-in?returnTo=%2Fcalendar");
    }

    /**
     * A shared sign-in Identity says is over would only be refused again, so its cookie is dropped, for the whole
     * domain as it was set, and the browser goes to the sign-in page, which sends it on afterwards.
     */
    @Test
    void should_DropTheSharedSignInAndAskToSignIn_when_IdentitySaysItIsOver() throws Exception {
        MockHttpServletResponse ended = send(sharing, sso("/calendar?view=week", new Cookie(SSO_COOKIE, "E".repeat(43))));

        assertThat(ended.getStatus()).isEqualTo(303);
        assertThat(ended.getHeader("Location")).isEqualTo("/sign-in?returnTo=%2Fcalendar%3Fview%3Dweek");
        assertThat(ended.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(ended.getContentAsString()).isEmpty();
        assertDropped(ended.getCookie(SSO_COOKIE));
        assertThat(ended.getCookies()).hasSize(1);
        assertThat(identity.traded).containsExactly("E".repeat(43) + " " + BROWSER_ADDRESS + " " + USER_AGENT);
        assertThat(identity.shared).isEmpty();
    }

    /**
     * A user this application does not admit is told so on the sign-in page. The shared sign-in is still good for the
     * applications that do admit them, so its cookie stays.
     */
    @Test
    void should_SayAccessIsDeniedAndKeepTheSharedSignIn_when_TheApplicationDoesNotAdmitItsUser() throws Exception {
        identity.tradeAnswer = new LoginStep(null, null, null, "ACCESS_DENIED");

        MockHttpServletResponse denied = send(sharing, sso("/calendar?view=week", sharedCookie()));

        assertThat(denied.getStatus()).isEqualTo(303);
        assertThat(denied.getHeader("Location"))
            .isEqualTo("/sign-in?returnTo=%2Fcalendar%3Fview%3Dweek&error=ACCESS_DENIED");
        assertThat(denied.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(denied.getCookies()).isEmpty();
        assertThat(identity.traded).hasSize(1);
    }

    /**
     * Any other refusal says nothing the user can act on: the browser goes to the sign-in page without a reason, and
     * the shared sign-in, which may work next time, keeps its cookie. Nothing Identity says reaches the address.
     */
    @ParameterizedTest
    @ValueSource(strings = {"RATE_LIMITED", "LOGIN_FAILED", "NOT_CONNECTED", "LOCKED", "VALIDATION_ERROR", "NO_FLOW",
        "Not Found", "access_denied", "ACCESS_DENIED ", "ACCESS_DENIED&returnTo=//evil.example",
        "INVALID_SSO_SESSION\r\nSet-Cookie: injected=1", "invalid_sso_session", "<script>alert(1)</script>"})
    void should_AskToSignInAndKeepTheSharedSignIn_when_IdentityRefusesItOtherwise(String error) throws Exception {
        identity.tradeAnswer = new LoginStep(null, null, null, error);

        MockHttpServletResponse refused = send(sharing, sso("/calendar", sharedCookie()));

        assertThat(refused.getStatus()).isEqualTo(303);
        assertThat(refused.getHeader("Location")).isEqualTo("/sign-in?returnTo=%2Fcalendar");
        assertThat(refused.getCookies()).isEmpty();
        assertThat(identity.traded).hasSize(1);
    }

    /** A step that would go on is no session either: a shared sign-in signs in at once or not at all. */
    @ParameterizedTest
    @ValueSource(strings = {"EMAIL_CODE", "TOTP", "SECURITY_KEY", "PASSKEY"})
    void should_AskToSignIn_when_IdentityAnswersTheSharedSignInWithAStepToGoOnWith(String next) throws Exception {
        identity.tradeAnswer = new LoginStep(LoginStep.Next.valueOf(next), FLOW, null, null);

        MockHttpServletResponse sent = send(sharing, sso("/calendar", sharedCookie()));

        assertThat(sent.getStatus()).isEqualTo(303);
        assertThat(sent.getHeader("Location")).isEqualTo("/sign-in?returnTo=%2Fcalendar");
        assertThat(sent.getCookies()).isEmpty();
    }

    /** With Identity out of reach nobody is signed in or out: the sign-in page tells the user, and the cookie stays. */
    @Test
    void should_AskToSignInAndKeepTheSharedSignIn_when_IdentityCannotBeReached() throws Exception {
        identity.tradeOutOfReach = true;
        MockHttpServletResponse untraded = send(sharing, sso("/calendar", sharedCookie()));
        MockHttpServletResponse unverified = send(sharing, sso("/calendar",
            new Cookie(VelodeIdentity.ACCESS_COOKIE, "unreachable-token"), sharedCookie()));

        for (MockHttpServletResponse sent : List.of(untraded, unverified)) {
            assertThat(sent.getStatus()).isEqualTo(303);
            assertThat(sent.getHeader("Location")).isEqualTo("/sign-in?returnTo=%2Fcalendar");
            assertThat(sent.getHeader("Cache-Control")).isEqualTo("no-store");
            assertThat(sent.getCookies()).isEmpty();
        }
        assertThat(identity.traded).hasSize(1);
    }

    /** A browser that holds no shared sign-in has nothing to ask Identity about: it goes to the sign-in page. */
    @Test
    void should_AskToSignInWithoutAskingIdentity_when_TheBrowserHoldsNoSharedSignIn() throws Exception {
        List<MockHttpServletRequest> requests = List.of(
            sso("/calendar"),
            sso("/calendar", new Cookie(SSO_COOKIE, "")),
            sso("/calendar", new Cookie("velode_identity_sso", SSO_TOKEN), new Cookie("__Host-velode_identity_sso", SSO_TOKEN)),
            sso("/calendar", flowCookie(FLOW), new Cookie(VelodeIdentity.ACCESS_COOKIE, "ended-token")));
        for (MockHttpServletRequest request : requests) {
            MockHttpServletResponse sent = send(sharing, request);

            assertThat(sent.getStatus()).isEqualTo(303);
            assertThat(sent.getHeader("Location")).isEqualTo("/sign-in?returnTo=%2Fcalendar");
            assertThat(sent.getHeader("Cache-Control")).isEqualTo("no-store");
            assertThat(sent.getCookies()).isEmpty();
        }
        assertThat(identity.traded).isEmpty();
    }

    /** An application that names no domain uses no shared sign-in, whatever cookie reaches it. */
    @Test
    void should_AskToSignInWithoutAskingIdentity_when_TheApplicationNamesNoDomain() throws Exception {
        for (VelodeIdentityFilter unshared : List.of(filter,
            new VelodeIdentityFilter(identity, APP_ORIGIN, "/sign-in", "/", null))) {
            MockHttpServletResponse sent = send(unshared, sso("/calendar", sharedCookie()));

            assertThat(sent.getStatus()).isEqualTo(303);
            assertThat(sent.getHeader("Location")).isEqualTo("/sign-in?returnTo=%2Fcalendar");
            assertThat(sent.getCookies()).isEmpty();
        }
        assertThat(identity.traded).isEmpty();
    }

    /**
     * Another site may send a browser to this address, so where it goes afterwards is only ever a path of this
     * application: anything else is home, signed in already, signed in here or sent to the sign-in page.
     */
    @ParameterizedTest
    @ValueSource(strings = {"", "//evil.example", "///evil.example", "/\\evil.example", "/calendar\\..\\admin",
        "https://evil.example", "//lista.velode.io/calendar", "javascript:alert(1)", "calendar", "?returnTo=/calendar",
        "/calendar\r\nSet-Cookie: injected=1", "/calendar\n", "/calendar\u0000", "/calendar\t", "/calendar\u007f", "LONG"})
    void should_OnlyReturnToPathsInsideThisApplication_when_UsingTheSharedSignIn(String asked) throws Exception {
        String returnTo = asked.replace("LONG", "/" + "a".repeat(1024));

        MockHttpServletResponse signedIn = send(sharing, sso(returnTo, sessionCookie()));
        MockHttpServletResponse entered = send(sharing, sso(returnTo, sharedCookie()));
        MockHttpServletResponse sent = send(sharing, sso(returnTo));

        assertThat(signedIn.getHeader("Location")).isEqualTo("/");
        assertThat(entered.getHeader("Location")).isEqualTo("/");
        assertThat(sent.getHeader("Location")).isEqualTo("/sign-in?returnTo=%2F");
    }

    /** A path of up to 1024 characters is followed, and home is where a browser that names none goes. */
    @Test
    void should_ReturnToAPathOfUpTo1024CharactersAndHomeWithoutOne() throws Exception {
        String longest = "/" + "a".repeat(1023);

        assertThat(send(sharing, sso(longest, sessionCookie())).getHeader("Location")).isEqualTo(longest);
        assertThat(send(sharing, sso(longest, sharedCookie())).getHeader("Location")).isEqualTo(longest);
        assertThat(send(sharing, sso(longest)).getHeader("Location")).isEqualTo("/sign-in?returnTo=%2F" + "a".repeat(1023));

        assertThat(send(sharing, sso(null, sessionCookie())).getHeader("Location")).isEqualTo("/");
        assertThat(send(sharing, sso(null, sharedCookie())).getHeader("Location")).isEqualTo("/");
        assertThat(send(sharing, sso(null)).getHeader("Location")).isEqualTo("/sign-in?returnTo=%2F");
        assertThat(send(sharing, under("/lista", sso(null, sessionCookie()))).getHeader("Location")).isEqualTo("/lista/");
    }

    /**
     * Where to return travels to the sign-in page as one parameter, whatever it holds: it cannot add a parameter of
     * its own, a reason for the page to show among them.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "/calendar?view=week&day=2026-12-07#top | %2Fcalendar%3Fview%3Dweek%26day%3D2026-12-07%23top",
        "/calendar&error=LOCKED                 | %2Fcalendar%26error%3DLOCKED",
        "/search?q=a b+c%20d                    | %2Fsearch%3Fq%3Da+b%2Bc%2520d",
        "/café/中                               | %2Fcaf%C3%A9%2F%E4%B8%AD",
        "/a/../b;x=1/./c                        | %2Fa%2F..%2Fb%3Bx%3D1%2F.%2Fc"
    })
    void should_EncodeWhereToReturnInTheSignInPagesAddress(String returnTo, String encoded) throws Exception {
        MockHttpServletResponse none = send(sharing, sso(returnTo));
        MockHttpServletResponse ended = send(sharing, sso(returnTo, new Cookie(SSO_COOKIE, "E".repeat(43))));
        identity.tradeAnswer = new LoginStep(null, null, null, "ACCESS_DENIED");
        MockHttpServletResponse denied = send(sharing, sso(returnTo, sharedCookie()));

        assertThat(none.getHeader("Location")).isEqualTo("/sign-in?returnTo=" + encoded);
        assertThat(ended.getHeader("Location")).isEqualTo("/sign-in?returnTo=" + encoded);
        assertThat(denied.getHeader("Location")).isEqualTo("/sign-in?returnTo=" + encoded + "&error=ACCESS_DENIED");
    }

    /**
     * Signing out of an application that shares its sign-in drops the cookie of the domain with the application's
     * own, so that no application under it tries a sign-in Identity has ended; whoever was or was not signed in, and
     * whether or not Identity could be told.
     */
    @Test
    void should_DropTheSharedSignIn_when_UserSignsOutOfAnApplicationThatSharesIt() throws Exception {
        MockHttpServletRequest signedIn = signOut();
        signedIn.setCookies(sessionCookie(), sharedCookie());
        MockHttpServletRequest unreachable = signOut();
        unreachable.setCookies(new Cookie(VelodeIdentity.ACCESS_COOKIE, "unreachable-token"), sharedCookie());

        for (MockHttpServletRequest request : List.of(signedIn, unreachable, signOut())) {
            MockHttpServletResponse signedOut = send(sharing, request);

            assertThat(signedOut.getStatus()).isEqualTo(303);
            assertThat(signedOut.getHeader("Location")).isEqualTo("/");
            Cookie session = signedOut.getCookie(VelodeIdentity.ACCESS_COOKIE);
            assertThat(session.getValue()).isEmpty();
            assertThat(session.getMaxAge()).isZero();
            assertThat(session.getDomain()).isNull();
            assertDropped(signedOut.getCookie(SSO_COOKIE));
            assertThat(signedOut.getCookie(VelodeIdentity.REFRESH_COOKIE).getMaxAge()).isZero();
            assertThat(signedOut.getCookies()).hasSize(3);
        }
        assertThat(identity.signedOut).containsExactly(SESSION_TOKEN);
        assertThat(identity.traded).isEmpty();
    }

    /** A sign-out that is refused drops nothing, and an application that shares nothing leaves the domain's cookie be. */
    @Test
    void should_LeaveTheCookieOfTheDomain_when_TheSignOutIsRefusedOrTheApplicationSharesNothing() throws Exception {
        MockHttpServletRequest link = new MockHttpServletRequest("GET", VelodeIdentityFilter.LOGOUT_PATH);
        link.setCookies(sessionCookie(), sharedCookie());
        MockHttpServletRequest unexplained = new MockHttpServletRequest("POST", VelodeIdentityFilter.LOGOUT_PATH);
        unexplained.setCookies(sessionCookie(), sharedCookie());
        MockHttpServletRequest forged = signOut();
        forged.addHeader("Sec-Fetch-Site", "cross-site");
        forged.setCookies(sessionCookie(), sharedCookie());

        assertThat(send(sharing, link).getCookies()).isEmpty();
        assertThat(send(sharing, unexplained).getCookies()).isEmpty();
        assertThat(send(sharing, forged).getCookies()).isEmpty();
        assertThat(identity.signedOut).isEmpty();

        for (VelodeIdentityFilter unshared : List.of(filter,
            new VelodeIdentityFilter(identity, APP_ORIGIN, "/sign-in", "/", null))) {
            MockHttpServletRequest signOut = signOut();
            signOut.setCookies(sessionCookie(), sharedCookie());

            MockHttpServletResponse signedOut = send(unshared, signOut);

            assertThat(signedOut.getStatus()).isEqualTo(303);
            assertThat(signedOut.getCookie(VelodeIdentity.ACCESS_COOKIE).getMaxAge()).isZero();
            assertThat(signedOut.getCookie(SSO_COOKIE)).isNull();
            assertThat(signedOut.getCookies()).hasSize(2);
        }
    }

    /** A step on the signed-in user's security keys, as the application's settings page sends it. */
    private static MockHttpServletRequest keysRequest(String method, String step, String body) {
        MockHttpServletRequest request = accountRequest(method, step, body == null ? "" : body);
        request.setRemoteAddr(BROWSER_ADDRESS);
        request.addHeader("User-Agent", USER_AGENT);
        return request;
    }

    /** Each of the four steps on the user's keys, as the page sends them: list, options, add and remove. */
    private static List<MockHttpServletRequest> keysRequests() {
        return List.of(
            keysRequest("GET", "security-keys", null),
            keysRequest("POST", "security-keys/registration-options", "{}"),
            keysRequest("POST", "security-keys/register",
                "{\"name\":\"Desk key\",\"credential\":" + quoted(NEW_CREDENTIAL) + "}"),
            keysRequest("POST", "security-keys/remove", "{\"keyId\":\"" + KEY_ID + "\"}"));
    }

    /** The keys of an answer, each as the page reads it. */
    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> keysOf(MockHttpServletResponse response) throws Exception {
        Object keys = json(response).get("keys");
        assertThat(keys).isInstanceOf(List.class);
        return (List<Map<String, Object>>) keys;
    }

    /** A provider's return as a form posted from the provider's own site: no cookie of this application follows it. */
    private static MockHttpServletRequest oauthForm(String... namesAndValues) {
        MockHttpServletRequest form = new MockHttpServletRequest("POST", VelodeIdentity.OAUTH_CALLBACK_PATH);
        form.setContentType("application/x-www-form-urlencoded");
        form.addHeader("Origin", "https://appleid.apple.com");
        form.addHeader("Sec-Fetch-Site", "cross-site");
        for (int index = 0; index < namesAndValues.length; index += 2) {
            if (namesAndValues[index + 1] != null) {
                form.setParameter(namesAndValues[index], namesAndValues[index + 1]);
            }
        }
        return form;
    }

    /** The GET a browser makes of the address an answer sends it to, with the cookies it holds for it. */
    private static MockHttpServletRequest followed(MockHttpServletResponse answer, Cookie... cookies) {
        String location = answer.getHeader("Location");
        assertThat(location).startsWith("/").doesNotContain("#", " ", "\r", "\n");
        int query = location.indexOf('?');
        MockHttpServletRequest request = new MockHttpServletRequest("GET", query < 0 ? location : location.substring(0, query));
        if (query >= 0) {
            for (String parameter : location.substring(query + 1).split("&")) {
                String[] parts = parameter.split("=", 2);
                assertThat(parts).as(location).hasSize(2);
                assertThat(request.getParameter(parts[0])).as(location).isNull();
                request.setParameter(parts[0], java.net.URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
            }
        }
        if (cookies.length > 0) {
            request.setCookies(cookies);
        }
        return request;
    }

    /** The flow is over: its cookie is dropped where it was set. */
    private static void assertFlowEnded(MockHttpServletResponse answer) {
        Cookie flow = answer.getCookie(FLOW_COOKIE);
        assertThat(flow).isNotNull();
        assertThat(flow.getValue()).isEmpty();
        assertThat(flow.getMaxAge()).isZero();
        assertThat(flow.getDomain()).isNull();
    }

    /** The same request to an application served below a context path. */
    private static MockHttpServletRequest under(String contextPath, MockHttpServletRequest request) {
        request.setContextPath(contextPath);
        request.setRequestURI(contextPath + request.getRequestURI());
        return request;
    }

    /** What the page sends with the step that finishes a sign-in. */
    private static String finishing(String step) {
        return switch (step) {
            case "code" -> "{\"code\":\"12345678\"}";
            case "totp" -> "{\"code\":\"123456\"}";
            default -> "{\"credential\":" + quoted(CREDENTIAL) + "}";
        };
    }

    /**
     * The shared sign-in is in the cookie of the domain: for every application under it, out of reach of scripts,
     * only over HTTPS, and for as long as the shared sign-in lasts.
     */
    private static void assertShared(Cookie cookie) {
        assertThat(cookie).isNotNull();
        assertThat(cookie.getName()).isEqualTo("__Secure-velode_identity_sso");
        assertThat(cookie.getValue()).isEqualTo(SSO_TOKEN);
        assertThat(cookie.getDomain()).isEqualTo(SSO_DOMAIN);
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getSecure()).isTrue();
        assertThat(cookie.getAttribute("SameSite")).isEqualTo("Lax");
        int lifetime = (int) SSO_LIFETIME.toSeconds();
        assertThat(cookie.getMaxAge()).isBetween(lifetime - 5, lifetime);
    }

    /** The cookie of the domain is dropped: emptied and expired with the attributes it was set with. */
    private static void assertDropped(Cookie cookie) {
        assertThat(cookie).isNotNull();
        assertThat(cookie.getValue()).isEmpty();
        assertThat(cookie.getMaxAge()).isZero();
        assertThat(cookie.getDomain()).isEqualTo(SSO_DOMAIN);
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getSecure()).isTrue();
        assertThat(cookie.getAttribute("SameSite")).isEqualTo("Lax");
    }

    /** A browser sent to the shared sign-in's address on its way to a page, with the cookies it holds. */
    private static MockHttpServletRequest sso(String returnTo, Cookie... cookies) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", VelodeIdentityFilter.SSO_PATH);
        if (returnTo != null) {
            request.setParameter("returnTo", returnTo);
        }
        request.setRemoteAddr(BROWSER_ADDRESS);
        request.addHeader("User-Agent", USER_AGENT);
        if (cookies.length > 0) {
            request.setCookies(cookies);
        }
        return request;
    }

    /** The cookie of a session of this application that Identity still knows. */
    private static Cookie sessionCookie() {
        return new Cookie(VelodeIdentity.ACCESS_COOKIE, SESSION_TOKEN);
    }

    /** The cookie of the domain, holding a shared sign-in Identity still knows. */
    private static Cookie sharedCookie() {
        return new Cookie(SSO_COOKIE, SSO_TOKEN);
    }

    private static MockHttpServletResponse send(VelodeIdentityFilter served, MockHttpServletRequest request)
        throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        served.doFilter(request, response, new MockFilterChain());
        return response;
    }

    /** The script as the connector's jar carries it. */
    private static byte[] script() throws Exception {
        try (java.io.InputStream script = VelodeIdentityFilter.class
            .getResourceAsStream("/com/velode/identity/connector/webauthn.js")) {
            assertThat(script).isNotNull();
            return script.readAllBytes();
        }
    }

    /** The flow the cookie of a step holds: a passkey sign-in has its own, apart from every other sign-in's. */
    private static LoginFlow flowOf(String step) {
        return "passkey".equals(step) ? PASSKEY_FLOW : FLOW;
    }

    /** The flow cookie of an email or passkey sign-in, as the connector sets it. */
    private static Cookie flowCookie(LoginFlow flow) {
        return new Cookie(FLOW_COOKIE, flow.id() + "." + flow.secret());
    }

    /** The second factors a stand-in step names, as a comma-separated list, or none. */
    private static List<String> methods(String names) {
        return names == null ? List.of() : List.of(names.split(","));
    }

    /** The flow goes on: its cookie holds it for another twenty minutes, out of reach of scripts and other sites. */
    private static void assertKept(Cookie cookie, LoginFlow flow) {
        assertThat(cookie).isNotNull();
        assertThat(cookie.getValue()).isEqualTo(flow.id() + "." + flow.secret());
        assertThat(cookie.getMaxAge()).isEqualTo(1200);
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getSecure()).isTrue();
        assertThat(cookie.getAttribute("SameSite")).isEqualTo("Lax");
    }

    /** The user's session is in its cookie and the flow that led to it is over. */
    private static void assertSignedIn(MockHttpServletResponse done) {
        int lifetime = (int) SESSION_LIFETIME.toSeconds();
        for (Cookie session : List.of(done.getCookie(VelodeIdentity.ACCESS_COOKIE),
            done.getCookie(VelodeIdentity.REFRESH_COOKIE))) {
            assertThat(session).isNotNull();
            assertThat(session.isHttpOnly()).isTrue();
            assertThat(session.getSecure()).isTrue();
            assertThat(session.getAttribute("SameSite")).isEqualTo("Lax");
            assertThat(session.getMaxAge()).isBetween(lifetime - 5, lifetime);
        }
        assertThat(done.getCookie(VelodeIdentity.ACCESS_COOKIE).getValue()).isEqualTo(SESSION_TOKEN);
        assertThat(done.getCookie(VelodeIdentity.REFRESH_COOKIE).getValue()).isEqualTo(REFRESH_TOKEN);
        Cookie flow = done.getCookie(FLOW_COOKIE);
        assertThat(flow).isNotNull();
        assertThat(flow.getValue()).isEmpty();
        assertThat(flow.getMaxAge()).isZero();
    }

    /** A text as a JSON string, the way a page's {@code JSON.stringify} writes it. */
    private static String quoted(String text) {
        StringBuilder quoted = new StringBuilder("\"");
        for (char character : text.toCharArray()) {
            if (character == '"' || character == '\\') {
                quoted.append('\\').append(character);
            } else if (character < 0x20) {
                quoted.append(String.format("\\u%04x", (int) character));
            } else {
                quoted.append(character);
            }
        }
        return quoted.append('"').toString();
    }

    /**
     * The JSON object of an answer, read by a parser that takes nothing but JSON: no control character as it is, no
     * loose quote and nothing after the object.
     */
    private static Map<String, Object> json(MockHttpServletResponse response) throws Exception {
        assertThat(response.getContentType()).startsWithIgnoringCase("application/json");
        assertThat(response.getCharacterEncoding()).isEqualToIgnoringCase("UTF-8");
        Object answer = new JSONParser(JSONParser.MODE_RFC4627)
            .parse(response.getContentAsString(StandardCharsets.UTF_8));
        assertThat(answer).isInstanceOf(net.minidev.json.JSONObject.class);
        return (net.minidev.json.JSONObject) answer;
    }

    /** The flow cookie of a provider sign-in started on the page, as the start sets it. */
    private Cookie startedFlow(String returnTo) throws Exception {
        // Control characters go in escaped, as JSON has them, and reach the connector as they are.
        StringBuilder escaped = new StringBuilder();
        returnTo.chars().forEach(character -> escaped.append(character < 0x20 || character == '\\' || character == '"'
            ? String.format("\\u%04x", character) : String.valueOf((char) character)));
        String body = "{\"provider\":\"google\",\"returnTo\":\"" + escaped + "\"}";
        Cookie flow = send(oauthStart(body)).getCookie(FLOW_COOKIE);
        assertThat(flow).as(returnTo).isNotNull();
        return flow;
    }

    private static MockHttpServletRequest oauthStart(String body) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/velode-identity/flow/oauth-start");
        request.setContentType("application/json");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        return request;
    }

    /** The provider's return, as a top-level navigation from its site. */
    private static MockHttpServletRequest oauthCallback(Cookie flow, String code) {
        MockHttpServletRequest callback = new MockHttpServletRequest("GET", VelodeIdentity.OAUTH_CALLBACK_PATH);
        if (flow != null) {
            callback.setCookies(flow);
        }
        callback.setParameter("state", "state-1");
        if (code != null) {
            callback.setParameter("code", code);
        }
        return callback;
    }

    /** A JSON step of the sign-in page, as a browser sends it. */
    private static MockHttpServletRequest flowStep(String step, String body, Cookie flow) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/velode-identity/flow/" + step);
        request.setContentType("application/json");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        request.setRemoteAddr(BROWSER_ADDRESS);
        request.addHeader("User-Agent", USER_AGENT);
        if (flow != null) {
            request.setCookies(flow);
        }
        return request;
    }

    /** The value of the flow cookie of a provider sign-in that lands at home. */
    private static String flowCookieValue() {
        return FLOW.id() + "." + FLOW.secret() + ".google.Lw";
    }

    /** The sign-out form of the application's own page, as a browser posts it. */
    private static MockHttpServletRequest signOut() {
        MockHttpServletRequest signOut = new MockHttpServletRequest("POST", VelodeIdentityFilter.LOGOUT_PATH);
        signOut.addHeader("Origin", APP_ORIGIN);
        return signOut;
    }

    private MockHttpServletResponse send(MockHttpServletRequest request) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response;
    }

    /**
     * Records the steps the page takes with the browser each serves, finishes the provider sign-ins it starts and
     * cannot reach Identity for {@code unreachable-code} or {@code unreachable-token}.
     */
    private static final class StubIdentity extends VelodeIdentity {

        static final UUID SETUP_ID = UUID.fromString("0b6f1e2d-3c4a-4b5c-8d9e-0f1a2b3c4d5e");
        static final String MANUAL_KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

        private final List<String> confirmed = new ArrayList<>();
        /** The access token of each request whose session the filter asked to renew. */
        private final List<String> renewed = new ArrayList<>();
        /** What renewing a request's session keeps; nothing unless a test says. */
        private Renewal renewal = Renewal.NONE;
        private boolean renewalOutOfReach;
        private final List<String> signedOut = new ArrayList<>();
        private final List<String> steps = new ArrayList<>();
        private final List<String> oauthStarts = new ArrayList<>();
        private final List<String> oauthCallbacks = new ArrayList<>();
        private String oauthStartError;
        private String oddError;
        /** What the page is told to render; null while the application is not connected. */
        private LoginOptions options = new LoginOptions(null, null, null, List.of(), false);
        /** What the emailed code and the provider's {@code second-factor-code} are answered with, when a test says. */
        private LoginStep secondFactor;
        /** What the browser is given to sign, and the second factors named with it for a security key. */
        private String keyOptions = KEY_OPTIONS;
        private List<String> keyMethods = List.of();
        /** Identity's refusal of every security-key and passkey step, when it refuses them. */
        private String keyError;
        /** Whether Identity cannot be reached for those steps. */
        private boolean outOfReach;
        /** The signed-in user's security keys, whether this application can add one, and what a new one is made from. */
        private List<SecurityKey> keys = List.of(
            new SecurityKey(KEY_ID, "Office key", KEY_CREATED, KEY_USED, true),
            new SecurityKey(OTHER_KEY_ID, "Old laptop", OLD_KEY_CREATED, null, false));
        private boolean keysAvailable = true;
        private String registrationOptions = REGISTRATION_OPTIONS;
        /** The steps taken on the keys, and the session and browser each was taken with. */
        private final List<String> keySteps = new ArrayList<>();
        private final List<String> keyCallers = new ArrayList<>();
        /** Identity's refusal of every step on the keys, when it refuses them. */
        private String keysError;
        /** The sessions Identity was asked to share, and the shared sign-ins it was asked to trade for a session. */
        private final List<String> shared = new ArrayList<>();
        private final List<String> traded = new ArrayList<>();
        /** What Identity shares a sign-in as; null when it declines. */
        private SharedSignIn sharedSignIn = new SharedSignIn(SSO_TOKEN, Instant.now().plus(SSO_LIFETIME));
        private boolean sharingOutOfReach;
        /** What Identity answers a shared sign-in with, when a test says. */
        private LoginStep tradeAnswer;
        private boolean tradeOutOfReach;

        StubIdentity() {
            super(new VelodeIdentityProperties(
                "https://iam.velode.io/o/organization", "https://lista.velode.io", null, null, null, null, null, null, null,
                null),
                null, null);
        }

        /** What the filter keeps after renewing a request's session; nothing unless a test says. */
        @Override
        Renewal renew(jakarta.servlet.http.HttpServletRequest request) {
            renewed.add(token(request));
            if (renewalOutOfReach) {
                throw new IdentityUnavailableException("Velode Identity could not be reached", null);
            }
            return renewal;
        }

        @Override
        public void signOut(String token) {
            if ("unreachable-token".equals(token)) {
                throw new IdentityUnavailableException("Velode Identity could not be reached", null);
            }
            signedOut.add(token);
        }

        @Override
        public Optional<LoginOptions> loginOptions() {
            return Optional.ofNullable(options);
        }

        @Override
        public LoginStep startLogin(String email, Browser browser, String turnstileToken) {
            steps.add("start " + email + " " + described(browser) + " " + turnstileToken);
            return new LoginStep(LoginStep.Next.EMAIL_CODE, FLOW, null, null);
        }

        @Override
        public LoginStep resendLoginCode(LoginFlow flow, Browser browser, String turnstileToken) {
            steps.add("resend " + flow.id() + " " + described(browser) + " " + turnstileToken);
            return new LoginStep(LoginStep.Next.EMAIL_CODE, flow, null, null);
        }

        @Override
        public LoginStep submitLoginCode(LoginFlow flow, String code, Browser browser) {
            steps.add("code " + flow.id() + " " + code + " " + described(browser));
            return secondFactor != null ? secondFactor : new LoginStep(LoginStep.Next.TOTP, flow, null, null);
        }

        @Override
        public LoginStep securityKeyOptions(LoginFlow flow, Browser browser) {
            steps.add("security-key-options " + flow.id() + " " + described(browser));
            return keyStep(new LoginStep(LoginStep.Next.SECURITY_KEY, flow, null, null, keyMethods, keyOptions));
        }

        @Override
        public LoginStep submitSecurityKey(LoginFlow flow, String credential, Browser browser, String turnstileToken) {
            steps.add("security-key " + flow.id() + " " + credential + " " + described(browser) + " " + turnstileToken);
            return keyStep(signed(FLOW, flow, credential));
        }

        /** A passkey sign-in starts a flow of its own. */
        @Override
        public LoginStep startPasskeyLogin(Browser browser) {
            steps.add("passkey-options " + described(browser));
            return keyStep(new LoginStep(LoginStep.Next.PASSKEY, PASSKEY_FLOW, null, null, List.of(), keyOptions));
        }

        @Override
        public LoginStep submitPasskey(LoginFlow flow, String credential, Browser browser) {
            steps.add("passkey " + flow.id() + " " + credential + " " + described(browser));
            return keyStep(signed(PASSKEY_FLOW, flow, credential));
        }

        /** The answer of a security-key or passkey step, unless Identity refuses those steps or cannot be reached. */
        private LoginStep keyStep(LoginStep answer) {
            if (outOfReach) {
                throw new IdentityUnavailableException("Velode Identity could not be reached", null);
            }
            return keyError != null ? new LoginStep(null, null, null, keyError) : answer;
        }

        /** Only the credential of the tests signs in, and only for the flow its sign-in started. */
        private static LoginStep signed(LoginFlow started, LoginFlow flow, String credential) {
            return started.equals(flow) && CREDENTIAL.equals(credential)
                ? new LoginStep(LoginStep.Next.DONE, null, session(), null)
                : new LoginStep(null, null, null, "INVALID_CREDENTIAL");
        }

        private static String described(Browser browser) {
            return browser.address() + " " + browser.userAgent();
        }

        @Override
        public AccountStep secondFactor(jakarta.servlet.http.HttpServletRequest request) {
            return signedIn(request) ? new AccountStep(new SecondFactor(false, false), null, null)
                : new AccountStep(null, null, AccountStep.SIGNED_OUT);
        }

        @Override
        public AccountStep startAuthenticatorSetup(jakarta.servlet.http.HttpServletRequest request) {
            return new AccountStep(null, new AuthenticatorSetup(SETUP_ID, MANUAL_KEY, "otpauth://totp/Velode",
                "data:image/png;base64,AA==", Instant.now().plus(Duration.ofMinutes(10))), null);
        }

        @Override
        public AccountStep confirmAuthenticator(
            jakarta.servlet.http.HttpServletRequest request, AuthenticatorSetup setup, String emailCode, String code
        ) {
            if (!MANUAL_KEY.equals(setup.manualKey())) {
                return new AccountStep(null, null, "SETUP_EXPIRED");
            }
            confirmed.add(setup.id() + " " + emailCode + " " + code);
            return new AccountStep(new SecondFactor(true, false), null, null);
        }

        @Override
        public AccountStep disableAuthenticator(jakarta.servlet.http.HttpServletRequest request, String code) {
            return new AccountStep(null, null, "INVALID_CODE");
        }

        private static boolean signedIn(jakarta.servlet.http.HttpServletRequest request) {
            return request.getCookies() != null && java.util.Arrays.stream(request.getCookies())
                .anyMatch(cookie -> VelodeIdentity.ACCESS_COOKIE.equals(cookie.getName()));
        }

        @Override
        public OAuthStart startOAuthLogin(String provider, Browser browser, String turnstileToken) {
            oauthStarts.add(provider + " " + described(browser) + " " + turnstileToken);
            if (oauthStartError != null) {
                return new OAuthStart(null, null, oauthStartError);
            }
            return new OAuthStart(FLOW, AUTHORIZATION_URL, null);
        }

        /**
         * Finishes the flow it started: {@code done-code} signs in, {@code totp-code} asks for an authenticator code,
         * {@code second-factor-code} goes on with the step a test chose, a returned error is a cancellation and
         * {@code odd-code} gets an answer that is no error code.
         */
        @Override
        public LoginStep completeOAuthLogin(
            LoginFlow flow, String state, String code, String error, String issuer, Browser browser
        ) {
            oauthCallbacks.add(state + " " + code + " " + error + " " + issuer + " " + described(browser));
            if ("unreachable-code".equals(code)) {
                throw new IdentityUnavailableException("Velode Identity could not be reached", null);
            }
            if (!FLOW.equals(flow)) {
                return new LoginStep(null, null, null, "NO_FLOW");
            }
            if (error != null) {
                return new LoginStep(null, null, null, "OAUTH_CANCELLED");
            }
            return switch (String.valueOf(code)) {
                case "done-code" -> new LoginStep(LoginStep.Next.DONE, null, session(), null);
                case "totp-code" -> new LoginStep(LoginStep.Next.TOTP, flow, null, null);
                case "second-factor-code" -> secondFactor;
                case "odd-code" -> new LoginStep(null, null, null, oddError);
                default -> new LoginStep(null, null, null, "OAUTH_FAILED");
            };
        }

        @Override
        public LoginStep submitAuthenticatorCode(LoginFlow flow, String code, Browser browser, String turnstileToken) {
            steps.add("totp " + flow.id() + " " + code + " " + described(browser) + " " + turnstileToken);
            return FLOW.equals(flow) && "123456".equals(code)
                ? new LoginStep(LoginStep.Next.DONE, null, session(), null)
                : new LoginStep(null, null, null, "INVALID_CODE");
        }

        /** Only the session of the tests is somebody's; Identity cannot be reached for {@code unreachable-token}. */
        @Override
        public Optional<IdentityUser> currentUser(jakarta.servlet.http.HttpServletRequest request) {
            String token = token(request);
            if ("unreachable-token".equals(token)) {
                throw new IdentityUnavailableException("Velode Identity could not be reached", null);
            }
            return SESSION_TOKEN.equals(token)
                ? Optional.of(new IdentityUser(UUID.randomUUID(), "user@velode.io")) : Optional.empty();
        }

        @Override
        public SecurityKeysStep securityKeys(jakarta.servlet.http.HttpServletRequest request) {
            SecurityKeysStep refused = keysRefusal("list", request);
            return refused != null ? refused : listed();
        }

        @Override
        public SecurityKeysStep securityKeyRegistrationOptions(jakarta.servlet.http.HttpServletRequest request) {
            SecurityKeysStep refused = keysRefusal("registration-options", request);
            return refused != null ? refused : new SecurityKeysStep(false, List.of(), registrationOptions, null);
        }

        /** Adds the key of the tests under the name it is given; Identity refuses a key without a name. */
        @Override
        public SecurityKeysStep registerSecurityKey(
            jakarta.servlet.http.HttpServletRequest request, String name, String credential
        ) {
            SecurityKeysStep refused = keysRefusal("register " + name + " " + credential, request);
            if (refused != null) {
                return refused;
            }
            if (name == null) {
                return SecurityKeysStep.failed("INVALID_NAME");
            }
            if (!NEW_CREDENTIAL.equals(credential)) {
                return SecurityKeysStep.failed("INVALID_CREDENTIAL");
            }
            List<SecurityKey> added = new ArrayList<>(keys);
            added.add(new SecurityKey(NEW_KEY_ID, name, KEY_USED, null, true));
            keys = added;
            return listed();
        }

        /** Removes the key it is given; Identity knows no key that is not the user's, and none without an id. */
        @Override
        public SecurityKeysStep removeSecurityKey(jakarta.servlet.http.HttpServletRequest request, UUID keyId) {
            SecurityKeysStep refused = keysRefusal("remove " + keyId, request);
            if (refused != null) {
                return refused;
            }
            List<SecurityKey> left = keys.stream().filter(key -> !key.id().equals(keyId)).toList();
            if (left.size() == keys.size()) {
                return SecurityKeysStep.failed("KEY_NOT_FOUND");
            }
            keys = left;
            return listed();
        }

        private SecurityKeysStep listed() {
            return new SecurityKeysStep(keysAvailable, keys, null, null);
        }

        /**
         * Records a step on the keys with who took it, and answers Identity's refusal of it, if it refuses: nothing
         * is asked for a request without a session cookie, as the connector asks nothing for one.
         */
        private SecurityKeysStep keysRefusal(String step, jakarta.servlet.http.HttpServletRequest request) {
            String token = token(request);
            if (token == null) {
                return SecurityKeysStep.failed(AccountStep.SIGNED_OUT);
            }
            keySteps.add(step);
            keyCallers.add(token + " " + described(Browser.of(request)));
            if (outOfReach) {
                throw new IdentityUnavailableException("Velode Identity could not be reached", null);
            }
            return keysError != null ? SecurityKeysStep.failed(keysError) : null;
        }

        private static String token(jakarta.servlet.http.HttpServletRequest request) {
            return request.getCookies() == null ? null : java.util.Arrays.stream(request.getCookies())
                .filter(cookie -> VelodeIdentity.ACCESS_COOKIE.equals(cookie.getName()))
                .map(Cookie::getValue).findFirst().orElse(null);
        }

        @Override
        public Optional<SharedSignIn> shareSignIn(IdentitySession session, Browser browser) {
            shared.add(session.accessToken() + " " + described(browser));
            if (sharingOutOfReach) {
                throw new IdentityUnavailableException("Velode Identity could not be reached", null);
            }
            return Optional.ofNullable(sharedSignIn);
        }

        /** Only the shared sign-in of the tests gets a session, unless a test says what Identity answers. */
        @Override
        public LoginStep signInWithSharedSignIn(String ssoToken, Browser browser) {
            traded.add(ssoToken + " " + described(browser));
            if (tradeOutOfReach) {
                throw new IdentityUnavailableException("Velode Identity could not be reached", null);
            }
            if (tradeAnswer != null) {
                return tradeAnswer;
            }
            return SSO_TOKEN.equals(ssoToken) ? done() : new LoginStep(null, null, null, LoginStep.INVALID_SSO_SESSION);
        }

        /** A sign-in that is done, with the session of the tests. */
        private static LoginStep done() {
            return new LoginStep(LoginStep.Next.DONE, null, session(), null);
        }

        private static IdentitySession session() {
            Instant now = Instant.now();
            return new IdentitySession(new IdentityUser(UUID.randomUUID(), "user@velode.io"), SESSION_TOKEN,
                now.plus(Duration.ofMinutes(15)), REFRESH_TOKEN, now.plus(SESSION_LIFETIME), now.plus(Duration.ofDays(30)));
        }
    }
}
