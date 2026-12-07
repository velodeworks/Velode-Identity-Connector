package com.velode.identity.connector;

import com.velode.identity.connector.ConnectionManager.Connection;
import com.velode.identity.connector.VelodeIdentity.Browser;
import com.velode.identity.connector.VelodeIdentity.IdentitySession;
import com.velode.identity.connector.VelodeIdentity.IdentityUser;
import com.velode.identity.connector.VelodeIdentity.LoginFlow;
import com.velode.identity.connector.VelodeIdentity.LoginOptions;
import com.velode.identity.connector.VelodeIdentity.LoginStep;
import com.velode.identity.connector.VelodeIdentity.OAuthStart;
import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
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
    private static final Duration SESSION_LIFETIME = Duration.ofHours(8);
    private static final LoginFlow FLOW = new LoginFlow(UUID.fromString("0f6d3c52-3b7e-4a51-9a59-6a2f1c3b8d10"),
        "F".repeat(43));
    private static final String AUTHORIZATION_URL = "https://accounts.google.com/o/oauth2/v2/auth?state=s";

    private final StubIdentity identity = new StubIdentity();
    private final VelodeIdentityFilter filter = new VelodeIdentityFilter(identity, APP_ORIGIN, "/sign-in", "/");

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

    @Test
    void should_IssueCookiesScriptsCannotReadAndOtherSitesCannotSend() throws Exception {
        Cookie flow = startedFlow("/");
        MockHttpServletResponse signedIn = send(oauthCallback(flow, "done-code"));
        Cookie session = signedIn.getCookie(VelodeIdentity.SESSION_COOKIE);
        MockHttpServletResponse signedOut = send(signOut());

        for (Cookie cookie : List.of(session, flow, signedIn.getCookie(FLOW_COOKIE),
            signedOut.getCookie(VelodeIdentity.SESSION_COOKIE))) {
            assertThat(cookie.isHttpOnly()).as(cookie.getName()).isTrue();
            assertThat(cookie.getSecure()).as(cookie.getName()).isTrue();
            assertThat(cookie.getAttribute("SameSite")).as(cookie.getName()).isEqualTo("Lax");
            assertThat(cookie.getPath()).as(cookie.getName()).isEqualTo("/");
        }
        int lifetime = (int) SESSION_LIFETIME.toSeconds();
        assertThat(session.getMaxAge()).isBetween(lifetime - 5, lifetime);
        assertThat(signedOut.getCookie(VelodeIdentity.SESSION_COOKIE).getMaxAge()).isZero();
    }

    /** Signing out takes effect at once, without waiting for the connector to ask Identity about the session again. */
    @Test
    void should_StopTrustingTheSession_when_UserSignsOut() throws Exception {
        MockHttpServletRequest signOut = signOut();
        signOut.setCookies(new Cookie("another", "value"), new Cookie(VelodeIdentity.SESSION_COOKIE, SESSION_TOKEN));

        MockHttpServletResponse home = send(signOut);

        assertThat(identity.signedOut).containsExactly(SESSION_TOKEN);
        assertThat(home.getStatus()).isEqualTo(303);
        assertThat(home.getHeader("Location")).isEqualTo("/");
        assertThat(home.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(home.getCookie(VelodeIdentity.SESSION_COOKIE).getMaxAge()).isZero();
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
        signOut.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, SESSION_TOKEN));
        MockFilterChain chain = new MockFilterChain();
        MockHttpServletResponse signedOut = new MockHttpServletResponse();

        configured.doFilter(signOut, signedOut, chain);

        assertThat(signedOut.getStatus()).isEqualTo(303);
        assertThat(signedOut.getHeader("Location")).isEqualTo(location);
        assertThat(signedOut.getContentAsString()).isEmpty();
        Cookie session = signedOut.getCookie(VelodeIdentity.SESSION_COOKIE);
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
        assertThat(signedOut.getCookie(VelodeIdentity.SESSION_COOKIE).getMaxAge()).isZero();
        assertThat(identity.signedOut).isEmpty();
        assertThat(identity.forgotten).isEmpty();
    }

    @Test
    void should_SignOutHere_when_IdentityCannotBeReached() throws Exception {
        VelodeIdentityFilter configured = new VelodeIdentityFilter(identity, APP_ORIGIN, "/sign-in", "/signed-out");
        MockHttpServletRequest signOut = signOut();
        signOut.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, "unreachable-token"));
        MockHttpServletResponse signedOut = new MockHttpServletResponse();

        configured.doFilter(signOut, signedOut, new MockFilterChain());

        assertThat(signedOut.getStatus()).isEqualTo(303);
        assertThat(signedOut.getHeader("Location")).isEqualTo("/signed-out");
        assertThat(signedOut.getCookie(VelodeIdentity.SESSION_COOKIE).getMaxAge()).isZero();
        assertThat(identity.forgotten).containsExactly("unreachable-token");
        assertThat(identity.signedOut).isEmpty();
    }

    /**
     * Another site can make a browser follow a link with the session cookie, and a browser without Fetch Metadata
     * does not say that it did.
     */
    @Test
    void should_KeepTheSession_when_SignOutIsALinkOrDoesNotSayWhereItCameFrom() throws Exception {
        MockHttpServletRequest link = new MockHttpServletRequest("GET", VelodeIdentityFilter.LOGOUT_PATH);
        link.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, SESSION_TOKEN));
        MockHttpServletResponse notAllowed = send(link);

        assertThat(notAllowed.getStatus()).isEqualTo(405);
        assertThat(notAllowed.getHeader("Allow")).isEqualTo("POST");
        assertThat(notAllowed.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();

        MockHttpServletRequest unexplained = new MockHttpServletRequest("POST", VelodeIdentityFilter.LOGOUT_PATH);
        unexplained.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, SESSION_TOKEN));
        MockHttpServletResponse refused = send(unexplained);

        assertThat(refused.getStatus()).isEqualTo(403);
        assertThat(refused.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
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
        "NULL     | NULL           | NULL                   | {\"providers\":[\"google\"]}",
        "site-key | identity_start | NULL                   | {\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"providers\":[\"google\"]}",
        "site-key | identity_start | identity_second_factor | {\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"secondFactorTurnstileAction\":\"identity_second_factor\",\"providers\":[\"google\"]}",
        "site-key | NULL           | identity_second_factor | {\"turnstileSiteKey\":\"site-key\",\"secondFactorTurnstileAction\":\"identity_second_factor\",\"providers\":[\"google\"]}",
        "site-key | NULL           | NULL                   | {\"turnstileSiteKey\":\"site-key\",\"providers\":[\"google\"]}",
        "NULL     | identity_start | identity_second_factor | {\"providers\":[\"google\"]}"
    })
    void should_TellThePageWhichTurnstileTokensItMayHaveToSolve(
        String siteKey, String action, String secondFactorAction, String answer
    ) throws Exception {
        identity.options = new LoginOptions(siteKey, action, secondFactorAction, List.of("google"));

        MockHttpServletResponse options = send(new MockHttpServletRequest("GET", "/velode-identity/flow/options"));

        assertThat(options.getStatus()).isEqualTo(200);
        assertThat(options.getContentAsString()).isEqualTo(answer);
        assertThat(options.getHeader("Cache-Control")).isEqualTo("no-store");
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
        confirm.setCookies(new jakarta.servlet.http.Cookie(VelodeIdentity.SESSION_COOKIE, SESSION_TOKEN), setupCookie);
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
        request.setCookies(new jakarta.servlet.http.Cookie(VelodeIdentity.SESSION_COOKIE, SESSION_TOKEN));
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
        }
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
        assertThat(new IdentitySession(user, SESSION_TOKEN, Instant.EPOCH).toString()).doesNotContain(SESSION_TOKEN);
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
        Cookie session = signedIn.getCookie(VelodeIdentity.SESSION_COOKIE);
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
        assertThat(signedIn.getCookie(VelodeIdentity.SESSION_COOKIE).getPath()).isEqualTo("/lista");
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
        assertThat(totp.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
        Cookie kept = totp.getCookie(FLOW_COOKIE);
        assertThat(kept.getValue()).isEqualTo(flow.getValue());
        assertThat(kept.getMaxAge()).isEqualTo(1200);

        MockHttpServletRequest code = new MockHttpServletRequest("POST", "/velode-identity/flow/totp");
        code.setContentType("application/json");
        code.setContent("{\"code\":\"123456\"}".getBytes(StandardCharsets.UTF_8));
        code.setCookies(kept);
        MockHttpServletResponse done = send(code);

        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(done.getCookie(VelodeIdentity.SESSION_COOKIE).getValue()).isEqualTo(SESSION_TOKEN);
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
        assertThat(failed.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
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
            assertThat(refused.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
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

    @Test
    void should_RefuseProviderReturn_when_ItIsNotAGet() throws Exception {
        MockHttpServletRequest posted = oauthCallback(startedFlow("/calendar"), "done-code");
        posted.setMethod("POST");

        MockHttpServletResponse refused = send(posted);

        assertThat(refused.getStatus()).isEqualTo(405);
        assertThat(refused.getHeader("Allow")).isEqualTo("GET");
        assertThat(refused.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
        assertThat(identity.oauthCallbacks).isEmpty();
    }

    /** The flow cookie of a provider sign-in started on the page, as the start sets it. */
    private Cookie startedFlow(String returnTo) throws Exception {
        // Control characters go in as they are, which the connector's lenient JSON parser keeps.
        String body = "{\"provider\":\"google\",\"returnTo\":\"" + returnTo.replace("\\", "\\\\") + "\"}";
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
        private final List<String> forgotten = new ArrayList<>();
        private final List<String> signedOut = new ArrayList<>();
        private final List<String> steps = new ArrayList<>();
        private final List<String> oauthStarts = new ArrayList<>();
        private final List<String> oauthCallbacks = new ArrayList<>();
        private String oauthStartError;
        private String oddError;
        /** What the page is told to render; null while the application is not connected. */
        private LoginOptions options = new LoginOptions(null, null, null, List.of());

        StubIdentity() {
            super(new VelodeIdentityProperties(
                "https://iam.velode.io/o/organization", "https://lista.velode.io", null, null, null, null, null, null, null),
                null, null);
        }

        @Override
        public void forget(String token) {
            forgotten.add(token);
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
            return new LoginStep(LoginStep.Next.TOTP, flow, null, null);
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
                .anyMatch(cookie -> VelodeIdentity.SESSION_COOKIE.equals(cookie.getName()));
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
         * a returned error is a cancellation and {@code odd-code} gets an answer that is no error code.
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

        private static IdentitySession session() {
            return new IdentitySession(new IdentityUser(UUID.randomUUID(), "user@velode.io"), SESSION_TOKEN,
                Instant.now().plus(SESSION_LIFETIME));
        }
    }
}
