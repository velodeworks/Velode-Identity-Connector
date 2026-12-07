package com.velode.identity.connector;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.velode.identity.connector.ConnectionManager.Connection;
import com.velode.identity.connector.VelodeIdentity.Browser;
import com.velode.identity.connector.VelodeIdentity.LoginFlow;
import com.velode.identity.connector.VelodeIdentity.LoginOptions;
import com.velode.identity.connector.VelodeIdentity.LoginStep;
import com.velode.identity.connector.VelodeIdentity.OAuthStart;
import jakarta.servlet.http.Cookie;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import net.minidev.json.JSONObject;
import net.minidev.json.parser.JSONParser;
import net.minidev.json.parser.ParseException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Drives the connector against a stand-in for Identity that keeps only what Identity keeps: which invitations
 * nobody has used, which keys are waiting, which one is approved and which user tokens are valid.
 */
@ExtendWith(OutputCaptureExtension.class)
class VelodeIdentityTest {

    private static final String ORGANIZATION = "891602e0-f43a-41de-a768-281aeaf8b913";
    private static final String USER_ID = "5b4084b4-8c5c-47a5-a1e2-9d1654a7338b";
    private static final Instant NOW = Instant.parse("2026-10-12T10:00:00Z");
    private static final String FLOW_ID = "0f6d3c52-3b7e-4a51-9a59-6a2f1c3b8d10";
    private static final String FLOW_SECRET = "F".repeat(43);
    private static final String BROWSER_ADDRESS = "198.51.100.7";
    private static final String USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0";
    private static final Browser BROWSER = new Browser(BROWSER_ADDRESS, USER_AGENT);
    private static final String INVITATION = "I".repeat(43);
    private static final UUID SETUP_ID = UUID.fromString("0b6f1e2d-3c4a-4b5c-8d9e-0f1a2b3c4d5e");
    private static final String MANUAL_KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    private static final String SECOND_INVITATION = "J".repeat(43);
    private static final String OAUTH_STATE = "S".repeat(43);
    /** What a browser signs, as the JSON text Identity writes it. */
    private static final String KEY_OPTIONS = "{\"challenge\":\"Y2hhbGxlbmdl\",\"timeout\":60000,\"rpId\":\"velode.io\","
        + "\"allowCredentials\":[{\"type\":\"public-key\",\"id\":\"AQID\"}],\"userVerification\":\"preferred\"}";
    /** What the browser answers, as the JSON text the page sends: the one credential Identity accepts. */
    private static final String CREDENTIAL = "{\"id\":\"AQID\",\"rawId\":\"AQID\",\"type\":\"public-key\",\"response\":"
        + "{\"clientDataJSON\":\"e30\",\"authenticatorData\":\"AA\",\"signature\":\"MEUC\"},\"clientExtensionResults\":{}}";
    /** A credential Identity answers with a session token it then disowns. */
    private static final String DISOWNED_CREDENTIAL = CREDENTIAL.replace("AQID", "BAUG");
    /** A credential Identity takes as a second factor only with a solved Turnstile token. */
    private static final String GUARDED_CREDENTIAL = CREDENTIAL.replace("AQID", "BwgJ");

    private final Set<String> invitations = new HashSet<>(Set.of(INVITATION));
    private final Set<String> pendingKeys = new HashSet<>();
    private final List<String> requests = new ArrayList<>();
    /** The path of each call in {@link #requests}, below the organization's API address. */
    private final List<String> paths = new ArrayList<>();
    private final MemoryStore store = new MemoryStore();
    private final java.util.concurrent.atomic.AtomicInteger discoveries = new java.util.concurrent.atomic.AtomicInteger();
    private volatile String toldAddresses;
    /** What an Identity that still passes the browser by its own sign-out names in its answer to a revocation. */
    private volatile String signOutUrl;
    /** The second-factor Turnstile action Identity names in its options, when it asks for one. */
    private volatile String secondFactorTurnstileAction;
    /** Whether starting a sign-in requires Turnstile, as it does unless the organization only asks for it later. */
    private volatile boolean startTurnstile = true;
    private volatile String approvedKey;
    private volatile boolean sessionEnded;
    private volatile boolean identityBusy;
    /** Whether calls to Identity end without an answer. */
    private volatile boolean outOfReach;
    /** Whether Identity has the login-flow steps of a provider sign-in, as one before them does not. */
    private volatile boolean providerSignIn;
    /** Whether Identity has the security-key and passkey steps of a sign-in, as one before them does not. */
    private volatile boolean keySteps = true;
    /** What Identity says of passkeys in its options, as JSON; null when it does not say, as one before them. */
    private volatile String passkeys;
    /** The data Identity answers the emailed code 66666666 and the provider's {@code second-factor-code} with. */
    private volatile String secondFactorAnswer;
    /** The data Identity answers the start of a passkey sign-in with, when it is not the usual one. */
    private volatile String passkeyStartAnswer;
    /** What Identity gives the browser to sign, as the text of its {@code options}. */
    private volatile String keyOptions = KEY_OPTIONS;
    private volatile CountDownLatch verificationArrived;
    private volatile CountDownLatch holdVerification;
    private HttpServer identity;
    private MutableClock clock;
    private ConnectionManager connections;
    private VelodeIdentity velodeIdentity;

    @BeforeEach
    void startIdentity() throws IOException {
        identity = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        identity.createContext("/api/organizations/" + ORGANIZATION, this::answer);
        identity.createContext("/o/" + ORGANIZATION + "/.well-known/velode-identity", this::tellAddresses);
        identity.start();
        clock = new MutableClock(NOW);
        connections = manager();
        velodeIdentity = new VelodeIdentity(properties(), connections, new IdentityClient(properties().url()));
    }

    @AfterEach
    void stopIdentity() {
        identity.stop(0);
    }

    /** The connection key and session tokens go where Identity says, so it is believed only about its own host. */
    @Test
    void should_AskIdentityOnceWhereTheOrganizationIsAndRefuseAnotherHost() {
        int before = discoveries.get();
        IdentityClient client = new IdentityClient(properties().url());
        client.post("/verify", "key", java.util.Map.of("token", "valid-token"));
        client.post("/verify", "key", java.util.Map.of("token", "valid-token"));
        assertThat(discoveries.get() - before).isEqualTo(1);
        assertThat(paths).containsExactly("/verify", "/verify");

        toldAddresses = addresses(ORGANIZATION, "https://elsewhere.example/api/organizations/" + ORGANIZATION, null);
        IdentityClient misled = new IdentityClient(properties().url());

        assertThatThrownBy(() -> misled.post("/verify", "key", java.util.Map.of("token", "valid-token")))
            .isInstanceOf(IdentityUnavailableException.class)
            .hasMessageContaining("velode.identity.url");
        assertThat(paths).hasSize(2);
    }

    /**
     * No browser goes to Identity, so the connector needs only where its own calls go: a document that names no
     * sign-in page is complete, and one an earlier Identity still names is not looked at, wherever it points.
     */
    @Test
    void should_NeedOnlyTheApiAddress_when_IdentitySaysWhereTheOrganizationIs() {
        String apiUrl = host() + "/api/organizations/" + ORGANIZATION;
        for (String loginUrl : new String[] {
            null, host() + "/sign-in", "https://elsewhere.example/sign-in", "https://user@elsewhere.example/sign-in?x=1#y",
            "not an address"
        }) {
            toldAddresses = addresses(ORGANIZATION, apiUrl, loginUrl);
            int sent = paths.size();

            IdentityClient.Response answered = new IdentityClient(properties().url())
                .post("/verify", "key", java.util.Map.of("token", "valid-token"));

            assertThat(answered.status()).as(String.valueOf(loginUrl)).isEqualTo(401);
            assertThat(paths).as(String.valueOf(loginUrl)).hasSize(sent + 1).last().isEqualTo("/verify");
        }

        // The address spells the organization as the panel shows it; Identity may spell it in another case.
        toldAddresses = addresses(ORGANIZATION.toUpperCase(java.util.Locale.ROOT), apiUrl, null);
        assertThat(new IdentityClient(properties().url()).post("/verify", "key", java.util.Map.of("token", "valid-token"))
            .status()).isEqualTo(401);
    }

    /** The connection key and session tokens travel to the API address, so nothing but Identity's own host is one. */
    @Test
    void should_RefuseTheApiAddress_when_ItIsNotOnIdentitysHostOrNamesAnotherOrganization() {
        String path = "/api/organizations/" + ORGANIZATION;
        int port = identity.getAddress().getPort();
        List<String> refused = new ArrayList<>();
        for (String apiUrl : new String[] {
            "https://elsewhere.example" + path,
            "http://localhost.elsewhere.example:" + port + path,
            "http://localhost:" + (port == 65535 ? port - 1 : port + 1) + path,
            "http://localhost" + path,
            "https://localhost:" + port + path,
            host() + path + "?next=https://elsewhere.example",
            host() + path + "?",
            host() + path + "#fragment",
            "http://user@localhost:" + port + path,
            "http://user:password@localhost:" + port + path,
            "//localhost:" + port + path,
            path,
            "not an address",
            ""
        }) {
            refused.add(addresses(ORGANIZATION, apiUrl, host() + "/sign-in"));
        }
        // No API address at all, another organization, or none named.
        refused.add(addresses(ORGANIZATION, null, host() + "/sign-in"));
        refused.add(addresses("0b6f1e2d-3c4a-4b5c-8d9e-0f1a2b3c4d5e", host() + path, null));
        refused.add(addresses(ORGANIZATION + "0", host() + path, null));
        refused.add(addresses(null, host() + path, null));

        for (String told : refused) {
            toldAddresses = told;
            IdentityClient misled = new IdentityClient(properties().url());

            assertThatThrownBy(() -> misled.post("/verify", "key", java.util.Map.of("token", "valid-token")))
                .as(told)
                .isInstanceOf(IdentityUnavailableException.class)
                .hasMessageContaining("velode.identity.url");
        }
        assertThat(paths).isEmpty();
    }

    /**
     * The browser is never sent to Identity, so a sign-in that an Identity before the security-key steps would
     * finish on its own page fails here, on the page's steps and on a provider's return alike.
     */
    @Test
    void should_FailTheSignIn_when_IdentityWouldFinishItOnItsOwnPage() throws Exception {
        providerSignIn = true;
        connect();
        assertThat(LoginStep.Next.values()).extracting(Enum::name).containsExactly("EMAIL_CODE", "TOTP", "SECURITY_KEY", "PASSKEY", "DONE");
        LoginFlow flow = velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow();

        LoginStep step = velodeIdentity.submitLoginCode(flow, "55555555", BROWSER);

        assertThat(step.failed()).isTrue();
        assertThat(step.error()).isEqualTo(LoginStep.LOGIN_FAILED);
        assertThat(step.next()).isNull();
        assertThat(step.session()).isNull();
        OAuthStart started = velodeIdentity.startOAuthLogin("google", BROWSER, null);
        LoginStep returned = velodeIdentity.completeOAuthLogin(started.flow(), OAUTH_STATE, "hosted-code", null, null, BROWSER);
        assertThat(returned.failed()).isTrue();
        assertThat(returned.error()).isEqualTo(LoginStep.LOGIN_FAILED);

        VelodeIdentityFilter filter = filter();
        Cookie emailFlow = flow(filter, "POST", "start", "{\"email\":\"user@velode.io\"}", null)
            .getCookie("velode_identity_flow");
        MockHttpServletResponse code = flow(filter, "POST", "code", "{\"code\":\"55555555\"}", emailFlow);
        assertThat(code.getStatus()).isEqualTo(503);
        assertThat(code.getContentAsString()).isEqualTo("{\"error\":\"LOGIN_FAILED\"}");
        assertThat(code.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
        assertThat(code.getHeader("Location")).isNull();

        Cookie providerFlow = flow(filter, "POST", "oauth-start", "{\"provider\":\"google\",\"returnTo\":\"/calendar\"}", null)
            .getCookie("velode_identity_flow");
        MockHttpServletRequest callback = new MockHttpServletRequest("GET", VelodeIdentity.OAUTH_CALLBACK_PATH);
        callback.setCookies(providerFlow);
        callback.setParameter("state", OAUTH_STATE);
        callback.setParameter("code", "hosted-code");
        MockHttpServletResponse failed = send(filter, callback);
        assertThat(failed.getStatus()).isEqualTo(303);
        assertThat(failed.getHeader("Location")).isEqualTo("/login?error=LOGIN_FAILED");
        assertThat(failed.getCookie("velode_identity_flow").getMaxAge()).isZero();
        assertThat(failed.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
    }

    /**
     * The signed-in user's second factor is managed through Identity with the session the request carries; without
     * one nothing is asked, and Identity's refusals reach the application as its error codes.
     */
    @Test
    void should_ManageTheSignedInUsersAuthenticatorThroughIdentity() {
        connections.maintain();
        approve();
        connections.maintain();
        MockHttpServletRequest signedIn = new MockHttpServletRequest();
        signedIn.setCookies(new jakarta.servlet.http.Cookie(VelodeIdentity.SESSION_COOKIE, "valid-token"));
        int before = requests.size();

        assertThat(velodeIdentity.secondFactor(new MockHttpServletRequest()).error())
            .isEqualTo(VelodeIdentity.AccountStep.SIGNED_OUT);
        assertThat(requests).hasSize(before);
        assertThat(velodeIdentity.secondFactor(signedIn).secondFactor())
            .isEqualTo(new VelodeIdentity.SecondFactor(false, true));

        VelodeIdentity.AuthenticatorSetup setup = velodeIdentity.startAuthenticatorSetup(signedIn).setup();
        assertThat(setup.id()).isEqualTo(SETUP_ID);
        assertThat(setup.manualKey()).isEqualTo(MANUAL_KEY);
        assertThat(setup.qrDataUri()).startsWith("data:image/png");
        assertThat(setup.toString()).doesNotContain(MANUAL_KEY);

        assertThat(velodeIdentity.confirmAuthenticator(signedIn, setup, "00000000", "123456").error())
            .isEqualTo("INVALID_EMAIL_CODE");
        assertThat(velodeIdentity.confirmAuthenticator(signedIn, setup, "87654321", "123456").secondFactor().authenticator())
            .isTrue();
        MockHttpServletRequest forged = new MockHttpServletRequest();
        forged.setCookies(new jakarta.servlet.http.Cookie(VelodeIdentity.SESSION_COOKIE, "other-token"));
        assertThat(velodeIdentity.secondFactor(forged).error()).isEqualTo("INVALID_SESSION");
    }

    /**
     * Identity counts wrong codes against the user's browser and records it in its audit trail, so every account
     * step names the address and the user agent of the request it serves, not the application's server.
     */
    @Test
    void should_TellIdentityTheBrowserOfTheRequest_when_ManagingTheSecondFactor() {
        connect();
        MockHttpServletRequest signedIn = new MockHttpServletRequest();
        signedIn.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, "valid-token"));
        signedIn.setRemoteAddr(BROWSER_ADDRESS);
        signedIn.addHeader("User-Agent", USER_AGENT);
        VelodeIdentity.AuthenticatorSetup setup = new VelodeIdentity.AuthenticatorSetup(SETUP_ID, MANUAL_KEY, null, null, null);

        assertThat(velodeIdentity.secondFactor(signedIn).failed()).isFalse();
        assertThat(velodeIdentity.startAuthenticatorSetup(signedIn).setup().id()).isEqualTo(SETUP_ID);
        assertThat(velodeIdentity.resendAuthenticatorCode(signedIn, setup).failed()).isFalse();
        assertThat(velodeIdentity.confirmAuthenticator(signedIn, setup, "87654321", "123456").failed()).isFalse();
        assertThat(velodeIdentity.disableAuthenticator(signedIn, "000000").error()).isEqualTo("INVALID_CODE");
        assertThat(velodeIdentity.disableAuthenticator(signedIn, "123456").secondFactor().authenticator()).isFalse();

        assertThat(paths).containsExactly("/account/second-factor", "/account/authenticator/setup",
            "/account/authenticator/resend", "/account/authenticator/confirm", "/account/authenticator/disable",
            "/account/authenticator/disable");
        assertThat(requests).allSatisfy(body -> assertThat(body).contains(
            "\"appSlug\":\"lista\"", "\"token\":\"valid-token\"", "\"clientAddress\":\"" + BROWSER_ADDRESS + "\"",
            "\"userAgent\":\"" + USER_AGENT + "\""));
        assertThat(lastSentTo("/account/authenticator/resend")).contains(
            "\"setupId\":\"" + SETUP_ID + "\"", "\"manualKey\":\"" + MANUAL_KEY + "\"");
        assertThat(lastSentTo("/account/authenticator/disable")).contains("\"code\":\"123456\"");
    }

    /** The settings page goes through the connector, which reads the browser from the page's own request. */
    @Test
    void should_TellIdentityTheBrowserOfTheRequest_when_TheSettingsPageAsks() throws Exception {
        connect();
        VelodeIdentityFilter filter = filter();
        String[][] steps = {
            {"GET", "second-factor", null}, {"POST", "authenticator/setup", "{}"},
            {"POST", "authenticator/resend", "{}"},
            {"POST", "authenticator/confirm", "{\"emailCode\":\"87654321\",\"code\":\"123456\"}"},
            {"POST", "authenticator/disable", "{\"code\":\"123456\"}"}
        };

        for (String[] step : steps) {
            MockHttpServletRequest request = new MockHttpServletRequest(step[0], "/velode-identity/account/" + step[1]);
            request.setRemoteAddr(BROWSER_ADDRESS);
            request.addHeader("User-Agent", USER_AGENT);
            request.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, "valid-token"),
                new Cookie("velode_identity_authenticator_setup", SETUP_ID + "." + MANUAL_KEY));
            if (step[2] != null) {
                request.setContentType("application/json");
                request.setContent(step[2].getBytes(StandardCharsets.UTF_8));
            }

            assertThat(send(filter, request).getStatus()).as(step[1]).isEqualTo(200);
            assertThat(lastSentTo("/account/" + step[1])).as(step[1]).contains(
                "\"token\":\"valid-token\"", "\"clientAddress\":\"" + BROWSER_ADDRESS + "\"",
                "\"userAgent\":\"" + USER_AGENT + "\"");
        }
        assertThat(paths).hasSize(steps.length);
    }

    /**
     * A sign-out ends the session at Identity at once, and at once here too, whatever is remembered about it. The
     * answer is not read: an address an earlier Identity names for the browser is not followed and a failure is not
     * the user's to see.
     */
    @Test
    void should_EndTheSessionAtIdentityAndReadNothingFromItsAnswer_when_UserSignsOut() {
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), new AtomicLong());
        signOutUrl = host() + "/o/" + ORGANIZATION + "/logout/return?ticket=t";
        assertThat(remembering.verify("valid-token")).isPresent();

        remembering.signOut("valid-token");

        assertThat(paths.getLast()).isEqualTo("/session/revoke");
        assertThat(requests.getLast()).isEqualTo("{\"appSlug\":\"lista\",\"token\":\"valid-token\"}");
        assertThat(sessionEnded).isTrue();
        assertThat(remembering.verify("valid-token")).isEmpty();

        // Nothing left to end, or an Identity that fails: the sign-out says nothing about it.
        remembering.signOut("valid-token");
        identityBusy = true;
        remembering.signOut("valid-token");
        identityBusy = false;
        assertThat(paths.stream().filter("/session/revoke"::equals)).hasSize(3);

        int sent = paths.size();
        remembering.signOut(null);
        remembering.signOut(" ");
        assertThat(paths).hasSize(sent);
    }

    /**
     * The sign-out form leaves the browser at the application's signed-out page. An earlier Identity names an address
     * of its own in its answer to end its sign-in there too; the browser is not sent to it.
     */
    @Test
    void should_LeaveTheBrowserInTheApplication_when_IdentityNamesAnAddressToSignOutAt() throws Exception {
        connect();
        signOutUrl = host() + "/o/" + ORGANIZATION + "/logout/return?ticket=t";
        for (String signedOutPage : new String[] {"/", "/signed-out"}) {
            sessionEnded = false;
            MockHttpServletRequest logout = new MockHttpServletRequest("POST", "/lista/velode-identity/logout");
            logout.setContextPath("/lista");
            logout.addHeader("Origin", "https://lista.velode.io");
            logout.addHeader("Sec-Fetch-Site", "same-origin");
            logout.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, "valid-token"));

            MockHttpServletResponse signedOut = send(new VelodeIdentityFilter(
                velodeIdentity, properties().appOrigin(), "/login", signedOutPage), logout);

            assertThat(signedOut.getStatus()).isEqualTo(303);
            assertThat(signedOut.getHeader("Location")).isEqualTo("/lista" + signedOutPage)
                .doesNotContain("localhost", "ticket");
            assertThat(signedOut.getCookie(VelodeIdentity.SESSION_COOKIE).getMaxAge()).isZero();
            assertThat(signedOut.getCookie(VelodeIdentity.SESSION_COOKIE).getPath()).isEqualTo("/lista");
            assertThat(signedOut.getContentAsString()).isEmpty();
            assertThat(paths.getLast()).isEqualTo("/session/revoke");
            assertThat(sessionEnded).isTrue();
        }
    }

    /** A sign-out does not wait for Identity: with Identity out of reach the user still leaves this application. */
    @Test
    void should_SignOutOfTheApplication_when_IdentityIsOutOfReach() throws Exception {
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), new AtomicLong());
        assertThat(remembering.verify("valid-token")).isPresent();
        assertThat(remembering.verify("valid-token")).isPresent();
        assertThat(verifications()).isOne();
        outOfReach = true;
        assertThatThrownBy(() -> remembering.verify("another-token")).isInstanceOf(IdentityUnavailableException.class);
        MockHttpServletRequest logout = new MockHttpServletRequest("POST", "/velode-identity/logout");
        logout.addHeader("Origin", "https://lista.velode.io");
        logout.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, "valid-token"));

        MockHttpServletResponse signedOut = send(new VelodeIdentityFilter(
            remembering, properties().appOrigin(), "/login", "/signed-out"), logout);

        assertThat(signedOut.getStatus()).isEqualTo(303);
        assertThat(signedOut.getHeader("Location")).isEqualTo("/signed-out");
        assertThat(signedOut.getCookie(VelodeIdentity.SESSION_COOKIE).getMaxAge()).isZero();
        // What Identity said about the session is no longer trusted: the next request asks again.
        outOfReach = false;
        assertThat(remembering.verify("valid-token")).isPresent();
        assertThat(verifications()).isEqualTo(2);
    }

    @Test
    void should_AuthenticateUsersOnlyAfterAdministratorApproves() {
        connections.maintain();

        assertThat(velodeIdentity.isConnected()).isFalse();
        assertThat(velodeIdentity.loginOptions()).isEmpty();
        assertThat(velodeIdentity.verify("valid-token")).isEmpty();
        velodeIdentity.signOut("valid-token");
        assertThat(pendingKeys).hasSize(1);
        assertThat(paths).containsExactly("/connection");
        assertThat(requests.getFirst()).contains("\"origin\":\"https://lista.velode.io\"",
            "\"name\":\"Lista \\\"beta\\\"\"", "\"invitation\":\"" + INVITATION + "\"");

        // The invitation is used by now; Identity knows the key and no longer looks at it.
        approve();
        connections.maintain();

        assertThat(velodeIdentity.verify("valid-token")).hasValueSatisfying(user -> {
            assertThat(user.userId()).hasToString(USER_ID);
            assertThat(user.email()).isEqualTo("user@velode.io");
        });
        assertThat(velodeIdentity.verify("expired-token")).isEmpty();
        assertThat(velodeIdentity.isConnected()).isTrue();
    }

    /** Identity returns no sign-in to the application, so asking to connect names no address for it to return one to. */
    @Test
    void should_NameNoCallback_when_AskingToConnect() {
        connections.maintain();
        approve();
        connections.maintain();

        assertThat(paths).containsExactly("/connection", "/connection");
        assertThat(requests).allSatisfy(body -> {
            assertThat(body).doesNotContainIgnoringCase("callback");
            assertThat(java.util.regex.Pattern.compile("\"([A-Za-z]+)\":").matcher(body).results()
                .map(field -> field.group(1))).containsExactly("origin", "name", "key", "invitation");
        });
    }

    @Test
    void should_ShareOneConnectionBetweenReplicas() {
        connections.maintain();
        ConnectionManager replica = manager();
        replica.maintain();

        assertThat(pendingKeys).hasSize(1);
        approve();
        replica.maintain();
        assertThat(replica.connected()).map(Connection::key).contains(approvedKey);
    }

    @Test
    void should_ReplaceItsKeyWhenDueAndLetOtherReplicasFollow() {
        connect();
        ConnectionManager replica = manager();
        replica.maintain();
        String firstKey = approvedKey;

        clock.advance(Duration.ofDays(29));
        connections.maintain();
        assertThat(approvedKey).isEqualTo(firstKey);

        clock.advance(Duration.ofDays(1));
        connections.maintain();
        assertThat(approvedKey).isNotEqualTo(firstKey);
        assertThat(connections.connected()).map(Connection::key).contains(approvedKey);

        VelodeIdentity replicaIdentity = new VelodeIdentity(properties(), replica, new IdentityClient(properties().url()));
        assertThat(replicaIdentity.verify("valid-token")).isPresent();
        assertThat(replica.connected()).map(Connection::key).contains(approvedKey);
    }

    @Test
    void should_KeepConnection_when_ItStoppedAfterIdentityAcceptedTheNewKey() {
        connect();
        clock.advance(Duration.ofDays(30));
        store.beforeCompareAndSet = (expected, updated) -> {
            if (expected.nextKey() != null && updated.nextKey() == null) {
                throw new IllegalStateException("Stopped before persisting the accepted key");
            }
        };

        assertThatThrownBy(connections::maintain).isInstanceOf(IllegalStateException.class);
        assertThat(store.load().map(Connection::decode)).map(Connection::nextKey).contains(approvedKey);
        store.beforeCompareAndSet = (expected, updated) -> { };

        assertThat(manager(identity -> identity.verify("valid-token"))).isPresent();
        assertThat(pendingKeys).isEmpty();
    }

    @Test
    void should_ShareOneCandidate_when_TwoReplicasRotateSimultaneously() throws Exception {
        connect();
        ConnectionManager replica = manager();
        replica.maintain();
        String previousKey = approvedKey;
        clock.advance(Duration.ofDays(30));
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        store.beforeCompareAndSet = (expected, updated) -> {
            if (expected.nextKey() == null && updated.nextKey() != null) {
                ready.countDown();
                await(release);
            }
        };
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<?> first = executor.submit(connections::maintain);
            Future<?> second = executor.submit(replica::maintain);
            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue();
            release.countDown();
            first.get(10, TimeUnit.SECONDS);
            second.get(10, TimeUnit.SECONDS);
        } finally {
            release.countDown();
            executor.shutdownNow();
        }

        connections.maintain();
        replica.maintain();
        assertThat(approvedKey).isNotEqualTo(previousKey);
        assertThat(connections.connected()).map(Connection::key).contains(approvedKey);
        assertThat(replica.connected()).map(Connection::key).contains(approvedKey);
        assertThat(velodeIdentity.verify("valid-token")).isPresent();
        assertThat(new VelodeIdentity(properties(), replica, new IdentityClient(properties().url()))
            .verify("valid-token")).isPresent();
        assertThat(pendingKeys).isEmpty();
    }

    @Test
    void should_IgnoreLateConfirmation_when_AnotherReplicaAlreadyRotatedAgain() throws Exception {
        connect();
        ConnectionManager replica = manager();
        replica.maintain();
        clock.advance(Duration.ofDays(30));
        CountDownLatch confirmationReady = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<Thread> delayedThread = new AtomicReference<>();
        store.beforeCompareAndSet = (expected, updated) -> {
            if (Thread.currentThread() == delayedThread.get()
                && expected.nextKey() != null && updated.nextKey() == null) {
                confirmationReady.countDown();
                await(release);
            }
        };
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            Future<?> delayed = executor.submit(() -> {
                delayedThread.set(Thread.currentThread());
                connections.maintain();
            });
            assertThat(confirmationReady.await(10, TimeUnit.SECONDS)).isTrue();
            String firstReplacement = approvedKey;
            replica.maintain();
            clock.advance(Duration.ofDays(30));
            replica.maintain();
            assertThat(approvedKey).isNotEqualTo(firstReplacement);
            release.countDown();
            delayed.get(10, TimeUnit.SECONDS);
        } finally {
            release.countDown();
            executor.shutdownNow();
        }

        assertThat(store.load().map(Connection::decode)).map(Connection::key).contains(approvedKey);
        assertThat(connections.connected()).map(Connection::key).contains(approvedKey);
        assertThat(replica.connected()).map(Connection::key).contains(approvedKey);
        assertThat(velodeIdentity.verify("valid-token")).isPresent();
        assertThat(pendingKeys).isEmpty();
    }

    @Test
    void should_ShareOneReconnection_when_TwoReplicasRecoverSimultaneously() throws Exception {
        connect();
        ConnectionManager replica = manager();
        replica.maintain();
        VelodeIdentity replicaIdentity = new VelodeIdentity(properties(), replica, new IdentityClient(properties().url()));
        approvedKey = null;
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        store.beforeCompareAndSet = (expected, updated) -> {
            if (expected.appSlug() != null && updated.appSlug() == null) {
                ready.countDown();
                await(release);
            }
        };
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<?> first = executor.submit(() -> velodeIdentity.verify("valid-token"));
            Future<?> second = executor.submit(() -> replicaIdentity.verify("valid-token"));
            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue();
            release.countDown();
            first.get(10, TimeUnit.SECONDS);
            second.get(10, TimeUnit.SECONDS);
        } finally {
            release.countDown();
            executor.shutdownNow();
        }

        connections.maintain();
        replica.maintain();
        assertThat(pendingKeys).isEmpty();
        // One replica started again with a new invitation is enough: the others ask with the key they share.
        invitations.add(SECOND_INVITATION);
        startedWith(SECOND_INVITATION).maintain();
        connections.maintain();
        replica.maintain();
        assertThat(pendingKeys).hasSize(1);
        approve();
        connections.maintain();
        replica.maintain();
        assertThat(velodeIdentity.verify("valid-token")).isPresent();
        assertThat(replicaIdentity.verify("valid-token")).isPresent();
        assertThat(pendingKeys).isEmpty();
    }

    /** The invitation that connected the application was used then, so connecting again takes another. */
    @Test
    void should_AskToConnectAgainWithNewKey_when_AdministratorDisconnects(CapturedOutput output) {
        connect();
        String disconnectedKey = approvedKey;
        approvedKey = null;

        assertThat(velodeIdentity.verify("valid-token")).isEmpty();
        assertThat(velodeIdentity.isConnected()).isFalse();
        connections.maintain();
        connections.maintain();

        assertThat(pendingKeys).isEmpty();
        assertThat(velodeIdentity.loginOptions()).isEmpty();
        assertThat(output).doesNotContain(INVITATION).containsOnlyOnce(
            "Velode Identity did not accept velode.identity.invitation: it was used, has expired or was created for"
                + " another address than https://lista.velode.io. Create a new one in the organization's panel");

        invitations.add(SECOND_INVITATION);
        ConnectionManager restarted = startedWith(SECOND_INVITATION);
        restarted.maintain();
        assertThat(pendingKeys).hasSize(1).doesNotContain(disconnectedKey);
        approve();
        restarted.maintain();
        assertThat(new VelodeIdentity(properties(), restarted, new IdentityClient(properties().url()))
            .verify("valid-token")).isPresent();
    }

    /**
     * Anyone could ask to connect and fill the list an administrator decides on, so Identity takes a request with
     * a key it has not seen only with an invitation. Without one the application runs, unconnected, and says once
     * what its operator has to do.
     */
    @Test
    void should_StayUnconnectedAndSayWhatToDo_when_IdentityNeedsAnInvitation(CapturedOutput output) {
        ConnectionManager uninvited = startedWith(null);
        uninvited.maintain();
        uninvited.maintain();

        assertThat(uninvited.connected()).isEmpty();
        assertThat(pendingKeys).isEmpty();
        assertThat(requests.getFirst()).doesNotContain("invitation");
        assertThat(output).containsOnlyOnce(
            "Velode Identity needs an invitation to connect this application. Create one for https://lista.velode.io"
                + " in the organization's panel and set velode.identity.invitation");

        // Started again with the invitation, the application asks with the key it already stored.
        connections.maintain();
        assertThat(pendingKeys).hasSize(1);
        approve();
        connections.maintain();
        assertThat(velodeIdentity.isConnected()).isTrue();
    }

    @Test
    void should_SignInOnTheApplicationsOwnPage_when_IdentityDecidesEveryStep() {
        assertThat(velodeIdentity.loginOptions()).isEmpty();
        assertThat(velodeIdentity.startLogin("user@velode.io", BROWSER, null).error()).isEqualTo(LoginStep.NOT_CONNECTED);
        connect();

        assertThat(velodeIdentity.loginOptions()).contains(new LoginOptions("site-key", "identity_start", null, List.of(), false));
        LoginStep started = velodeIdentity.startLogin("user@velode.io", BROWSER, "solved-token");
        assertThat(started.next()).isEqualTo(LoginStep.Next.EMAIL_CODE);
        assertThat(started.flow()).isEqualTo(new LoginFlow(UUID.fromString(FLOW_ID), FLOW_SECRET));
        assertThat(started.flow()).hasToString("LoginFlow[id=" + FLOW_ID + "]");
        assertThat(requests.getLast()).contains(
            "\"appSlug\":\"lista\"", "\"email\":\"user@velode.io\"", "\"clientAddress\":\"" + BROWSER_ADDRESS + "\"",
            "\"turnstileToken\":\"solved-token\"");

        assertThat(velodeIdentity.submitLoginCode(started.flow(), "00000000", BROWSER).error()).isEqualTo("INVALID_CODE");
        LoginStep totp = velodeIdentity.submitLoginCode(started.flow(), "22222222", BROWSER);
        assertThat(totp.next()).isEqualTo(LoginStep.Next.TOTP);
        assertThat(totp.flow()).isEqualTo(started.flow());
        LoginStep done = velodeIdentity.submitAuthenticatorCode(totp.flow(), "123456", BROWSER, null);
        assertThat(done.next()).isEqualTo(LoginStep.Next.DONE);
        assertThat(done.session().token()).isEqualTo("valid-token");
        assertThat(done.session().user().userId()).hasToString(USER_ID);
        assertThat(done.session().expiresAt()).isEqualTo(NOW.plus(Duration.ofDays(1)));
        assertThat(done.session()).hasToString("IdentitySession[user=" + done.session().user() + "]");
        assertThat(requests.getLast()).contains("\"token\":\"valid-token\"");
    }

    /**
     * Identity applies its limits and lockouts to the user's browser and records it, so every step of a sign-in
     * names the browser's address and what it calls itself.
     */
    @Test
    void should_TellIdentityTheBrowsersAddressAndUserAgent_when_SigningIn() {
        providerSignIn = true;
        connect();
        String[] browser = {"\"clientAddress\":\"" + BROWSER_ADDRESS + "\"", "\"userAgent\":\"" + USER_AGENT + "\""};

        LoginFlow flow = velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow();
        assertThat(velodeIdentity.resendLoginCode(flow, BROWSER, "solved-token").next()).isEqualTo(LoginStep.Next.EMAIL_CODE);
        assertThat(velodeIdentity.submitLoginCode(flow, "22222222", BROWSER).next()).isEqualTo(LoginStep.Next.TOTP);
        assertThat(velodeIdentity.submitAuthenticatorCode(flow, "123456", BROWSER, null).next()).isEqualTo(LoginStep.Next.DONE);
        OAuthStart started = velodeIdentity.startOAuthLogin("google", BROWSER, null);
        assertThat(velodeIdentity.completeOAuthLogin(started.flow(), OAUTH_STATE, "done-code", null, null, BROWSER).next())
            .isEqualTo(LoginStep.Next.DONE);

        for (String step : new String[] {"start", "resend", "email-code", "totp", "oauth-start", "oauth-callback"}) {
            assertThat(lastSentTo("/login-flow/" + step)).as(step).contains(browser);
        }
        assertThat(lastSentTo("/login-flow/resend")).contains("\"turnstileToken\":\"solved-token\"",
            "\"flowId\":\"" + FLOW_ID + "\"");
        // Asking who a session belongs to, or what the page shows, serves no browser in particular.
        velodeIdentity.loginOptions();
        assertThat(lastSentTo("/verify")).doesNotContain("clientAddress", "userAgent");
        assertThat(lastSentTo("/login-flow/options")).isEqualTo("{\"appSlug\":\"lista\"}");
    }

    /** The page's steps go through the connector, which reads the browser from the page's own request. */
    @Test
    void should_TellIdentityTheBrowserOfTheRequest_when_TheSignInPageAsks() throws Exception {
        providerSignIn = true;
        connect();
        VelodeIdentityFilter filter = filter();
        String[] browser = {"\"clientAddress\":\"" + BROWSER_ADDRESS + "\"", "\"userAgent\":\"" + USER_AGENT + "\""};

        Cookie flowCookie = flow(filter, "POST", "start", "{\"email\":\"user@velode.io\"}", null)
            .getCookie("velode_identity_flow");
        assertThat(flow(filter, "POST", "resend", "{}", flowCookie).getStatus()).isEqualTo(200);
        assertThat(flow(filter, "POST", "code", "{\"code\":\"22222222\"}", flowCookie).getStatus()).isEqualTo(200);
        assertThat(flow(filter, "POST", "totp", "{\"code\":\"123456\"}", flowCookie).getStatus()).isEqualTo(200);
        Cookie providerFlow = flow(filter, "POST", "oauth-start", "{\"provider\":\"google\"}", null)
            .getCookie("velode_identity_flow");
        MockHttpServletRequest callback = new MockHttpServletRequest("GET", VelodeIdentity.OAUTH_CALLBACK_PATH);
        callback.setRemoteAddr(BROWSER_ADDRESS);
        callback.addHeader("User-Agent", USER_AGENT);
        callback.setCookies(providerFlow);
        callback.setParameter("state", OAUTH_STATE);
        callback.setParameter("code", "done-code");
        assertThat(send(filter, callback).getStatus()).isEqualTo(303);

        for (String step : new String[] {"start", "resend", "email-code", "totp", "oauth-start", "oauth-callback"}) {
            assertThat(lastSentTo("/login-flow/" + step)).as(step).contains(browser);
        }
    }

    /**
     * Identity keeps 512 characters of a user agent, so no more is sent, and a browser that names none is not given
     * one; the address alone still tells Identity whom to count.
     */
    @Test
    void should_SendAtMost512CharactersOfTheUserAgentAndNoneWhenTheBrowserNamesNone() {
        connect();
        String kept = "A".repeat(512);
        assertThat(new Browser(BROWSER_ADDRESS, kept + "B".repeat(100)).userAgent()).isEqualTo(kept);
        assertThat(new Browser(BROWSER_ADDRESS, kept).userAgent()).isEqualTo(kept);
        assertThat(new Browser(BROWSER_ADDRESS, kept + "B")).isEqualTo(new Browser(BROWSER_ADDRESS, kept));

        velodeIdentity.startLogin("user@velode.io", new Browser(BROWSER_ADDRESS, kept + "B".repeat(100)), null);
        assertThat(requests.getLast()).contains("\"userAgent\":\"" + kept + "\"").doesNotContain("B");

        for (String none : new String[] {null, "", " ", "\t "}) {
            velodeIdentity.startLogin("user@velode.io", new Browser(BROWSER_ADDRESS, none), null);
            assertThat(requests.getLast()).as(String.valueOf(none))
                .contains("\"clientAddress\":\"" + BROWSER_ADDRESS + "\"").doesNotContain("userAgent");
        }
        velodeIdentity.startLogin("user@velode.io", new Browser(null, USER_AGENT), null);
        assertThat(requests.getLast()).contains("\"userAgent\":\"" + USER_AGENT + "\"").doesNotContain("clientAddress");
    }

    /** The browser of a request is the address it came from and its {@code User-Agent} header. */
    @Test
    void should_ReadTheBrowserFromTheRequest() throws Exception {
        connect();
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr(BROWSER_ADDRESS);
        assertThat(Browser.of(request)).isEqualTo(new Browser(BROWSER_ADDRESS, null));
        request.addHeader("User-Agent", USER_AGENT);
        assertThat(Browser.of(request)).isEqualTo(BROWSER);

        // An over-long header is cut on its way to Identity, and a request without one sends none.
        MockHttpServletRequest verbose = flowRequest("POST", "start", "{\"email\":\"user@velode.io\"}", "A".repeat(600));
        assertThat(Browser.of(verbose).userAgent()).isEqualTo("A".repeat(512));
        assertThat(send(filter(), verbose).getStatus()).isEqualTo(200);
        assertThat(requests.getLast()).contains("\"userAgent\":\"" + "A".repeat(512) + "\"",
            "\"clientAddress\":\"" + BROWSER_ADDRESS + "\"").doesNotContain("A".repeat(513));

        for (String none : new String[] {null, "", "  "}) {
            MockHttpServletRequest silent = flowRequest("POST", "start", "{\"email\":\"user@velode.io\"}", none);
            assertThat(send(filter(), silent).getStatus()).as(String.valueOf(none)).isEqualTo(200);
            assertThat(requests.getLast()).as(String.valueOf(none))
                .contains("\"clientAddress\":\"" + BROWSER_ADDRESS + "\"").doesNotContain("userAgent");

            MockHttpServletRequest signedIn = new MockHttpServletRequest();
            signedIn.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, "valid-token"));
            signedIn.setRemoteAddr(BROWSER_ADDRESS);
            if (none != null) {
                signedIn.addHeader("User-Agent", none);
            }
            assertThat(velodeIdentity.secondFactor(signedIn).failed()).isFalse();
            assertThat(requests.getLast()).as(String.valueOf(none))
                .contains("\"clientAddress\":\"" + BROWSER_ADDRESS + "\"").doesNotContain("userAgent");
        }
        MockHttpServletRequest verboseAccount = new MockHttpServletRequest();
        verboseAccount.setCookies(new Cookie(VelodeIdentity.SESSION_COOKIE, "valid-token"));
        verboseAccount.addHeader("User-Agent", "A".repeat(513));
        assertThat(velodeIdentity.secondFactor(verboseAccount).failed()).isFalse();
        assertThat(requests.getLast()).contains("\"userAgent\":\"" + "A".repeat(512) + "\"").doesNotContain("A".repeat(513));
    }

    /**
     * After some wrong authenticator codes Identity asks for a Turnstile token with the next one. The page solves it
     * for the action Identity names and the connector passes it on; while Identity asks for none, none is sent.
     */
    @Test
    void should_SendTheTurnstileTokenWithTheAuthenticatorCode_when_IdentityAsksForOne() throws Exception {
        connect();
        LoginFlow flow = velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow();
        assertThat(velodeIdentity.submitLoginCode(flow, "22222222", BROWSER).next()).isEqualTo(LoginStep.Next.TOTP);

        assertThat(velodeIdentity.submitAuthenticatorCode(flow, "654321", BROWSER, null).error())
            .isEqualTo("TURNSTILE_REJECTED");
        assertThat(lastSentTo("/login-flow/totp")).doesNotContain("turnstileToken");
        LoginStep done = velodeIdentity.submitAuthenticatorCode(flow, "654321", BROWSER, "solved-token");
        assertThat(done.next()).isEqualTo(LoginStep.Next.DONE);
        assertThat(lastSentTo("/login-flow/totp")).contains("\"code\":\"654321\"", "\"turnstileToken\":\"solved-token\"");

        VelodeIdentityFilter filter = filter();
        Cookie flowCookie = flow(filter, "POST", "start", "{\"email\":\"user@velode.io\"}", null)
            .getCookie("velode_identity_flow");
        assertThat(flow(filter, "POST", "code", "{\"code\":\"22222222\"}", flowCookie).getContentAsString())
            .isEqualTo("{\"next\":\"TOTP\",\"methods\":[\"TOTP\"]}");
        MockHttpServletResponse asked = flow(filter, "POST", "totp", "{\"code\":\"654321\"}", flowCookie);
        assertThat(asked.getStatus()).isEqualTo(400);
        assertThat(asked.getContentAsString()).isEqualTo("{\"error\":\"TURNSTILE_REJECTED\"}");
        assertThat(asked.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
        assertThat(lastSentTo("/login-flow/totp")).doesNotContain("turnstileToken");

        MockHttpServletResponse solved = flow(filter, "POST", "totp",
            "{\"code\":\"654321\",\"turnstileToken\":\"solved-token\"}", flowCookie);
        assertThat(solved.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(solved.getCookie(VelodeIdentity.SESSION_COOKIE).getValue()).isEqualTo("valid-token");
        assertThat(lastSentTo("/login-flow/totp")).contains("\"turnstileToken\":\"solved-token\"");
    }

    /**
     * The page needs the action to solve that token for. Identity names it apart from the action of a token that
     * starts a sign-in, which an organization may not require at all.
     */
    @Test
    void should_NameTheSecondFactorTurnstileAction_when_IdentityNamesOne() throws Exception {
        connect();
        VelodeIdentityFilter filter = filter();
        secondFactorTurnstileAction = "identity_second_factor";

        assertThat(velodeIdentity.loginOptions())
            .contains(new LoginOptions("site-key", "identity_start", "identity_second_factor", List.of(), false));
        assertThat(flow(filter, "GET", "options", null, null).getContentAsString()).isEqualTo(
            "{\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\","
                + "\"secondFactorTurnstileAction\":\"identity_second_factor\",\"providers\":[],\"passkeys\":false}");

        startTurnstile = false;
        assertThat(velodeIdentity.loginOptions())
            .contains(new LoginOptions("site-key", null, "identity_second_factor", List.of(), false));
        assertThat(flow(filter, "GET", "options", null, null).getContentAsString()).isEqualTo(
            "{\"turnstileSiteKey\":\"site-key\",\"secondFactorTurnstileAction\":\"identity_second_factor\",\"providers\":[],\"passkeys\":false}");
    }

    @Test
    void should_RefuseSession_when_IdentityDoesNotConfirmTheTokenItIssued() {
        connect();
        LoginStep started = velodeIdentity.startLogin("user@velode.io", BROWSER, null);

        LoginStep done = velodeIdentity.submitLoginCode(started.flow(), "33333333", BROWSER);

        assertThat(done.failed()).isTrue();
        assertThat(done.error()).isEqualTo(LoginStep.LOGIN_FAILED);
        assertThat(done.session()).isNull();
    }

    @Test
    void should_KeepFlowInHttpOnlyCookieAndSetSessionOnlyWhenDone() throws Exception {
        connect();
        VelodeIdentityFilter filter = filter();

        MockHttpServletResponse options = flow(filter, "GET", "options", null, null);
        assertThat(options.getContentAsString())
            .isEqualTo("{\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"providers\":[],\"passkeys\":false}");
        MockHttpServletResponse started = flow(filter, "POST", "start", "{\"email\":\"user@velode.io\"}", null);
        assertThat(started.getStatus()).isEqualTo(200);
        assertThat(started.getContentAsString()).isEqualTo("{\"next\":\"EMAIL_CODE\"}");
        Cookie flowCookie = started.getCookie("velode_identity_flow");
        assertThat(flowCookie).isNotNull();
        assertThat(flowCookie.isHttpOnly()).isTrue();
        assertThat(flowCookie.getSecure()).isTrue();

        MockHttpServletResponse wrong = flow(filter, "POST", "code", "{\"code\":\"00000000\"}", flowCookie);
        assertThat(wrong.getStatus()).isEqualTo(400);
        assertThat(wrong.getContentAsString()).isEqualTo("{\"error\":\"INVALID_CODE\"}");
        assertThat(wrong.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();

        MockHttpServletResponse done = flow(filter, "POST", "code", "{\"code\":\"12345678\"}", flowCookie);
        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(done.getCookie(VelodeIdentity.SESSION_COOKIE)).satisfies(session -> {
            assertThat(session.getValue()).isEqualTo("valid-token");
            assertThat(session.isHttpOnly()).isTrue();
        });
        assertThat(done.getCookie("velode_identity_flow").getMaxAge()).isZero();

        assertThat(flow(filter, "POST", "code", "{\"code\":\"12345678\"}", null).getContentAsString())
            .isEqualTo("{\"error\":\"NO_FLOW\"}");
        MockHttpServletRequest form = new MockHttpServletRequest("POST", "/velode-identity/flow/start");
        form.setContentType("application/x-www-form-urlencoded");
        form.setContent("email=user@velode.io".getBytes(StandardCharsets.UTF_8));
        assertThat(send(filter, form).getStatus()).isEqualTo(415);
    }

    @Test
    void should_RefuseToSignInOrOut_when_AnotherSiteStartsTheRequest() throws Exception {
        connect();
        VelodeIdentityFilter filter = filter();
        String email = "{\"email\":\"user@velode.io\"}";

        for (String[] header : new String[][] {
            {"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"},
            {"Origin", "https://evil.example"}, {"Origin", "https://lista.velode.io.evil.example"}, {"Origin", "null"}
        }) {
            MockHttpServletRequest forged = flowRequest("POST", "start", email);
            forged.addHeader(header[0], header[1]);
            MockHttpServletResponse refused = send(filter, forged);
            assertThat(refused.getStatus()).as(header[1]).isEqualTo(403);
            assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"CROSS_ORIGIN\"}");
            assertThat(refused.getCookie("velode_identity_flow")).isNull();
        }
        assertThat(requests).isEmpty();

        MockHttpServletRequest own = flowRequest("POST", "start", email);
        own.addHeader("Sec-Fetch-Site", "same-origin");
        own.addHeader("Origin", "https://lista.velode.io");
        MockHttpServletResponse started = send(filter, own);
        assertThat(started.getStatus()).isEqualTo(200);
        assertThat(started.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");

        MockHttpServletRequest forgedLogout = new MockHttpServletRequest("POST", "/velode-identity/logout");
        forgedLogout.addHeader("Sec-Fetch-Site", "cross-site");
        forgedLogout.addHeader("Origin", "https://evil.example");
        MockHttpServletResponse kept = send(filter, forgedLogout);
        assertThat(kept.getStatus()).isEqualTo(403);
        assertThat(kept.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();

        MockHttpServletRequest logout = new MockHttpServletRequest("POST", "/velode-identity/logout");
        logout.addHeader("Sec-Fetch-Site", "same-origin");
        logout.addHeader("Origin", "https://lista.velode.io");
        MockHttpServletResponse signedOut = send(filter, logout);
        assertThat(signedOut.getStatus()).isEqualTo(303);
        assertThat(signedOut.getHeader("Location")).isEqualTo("/");
        assertThat(signedOut.getCookie(VelodeIdentity.SESSION_COOKIE).getMaxAge()).isZero();
        assertThat(signedOut.getHeader("Cache-Control")).isEqualTo("no-store");
    }

    @Test
    void should_RefuseSession_when_IdentityAnswersWithoutAUsableUserTokenOrExpiry() {
        connect();

        assertThat(velodeIdentity.verify("incomplete-token")).isEmpty();
        LoginStep started = velodeIdentity.startLogin("user@velode.io", BROWSER, null);
        assertThat(velodeIdentity.submitLoginCode(started.flow(), "44444444", BROWSER).error())
            .isEqualTo(LoginStep.LOGIN_FAILED);
        assertThat(velodeIdentity.startLogin("broken@velode.io", BROWSER, null).error())
            .isEqualTo(LoginStep.LOGIN_FAILED);
    }

    /** Identity's answers are small; a far longer one comes from something broken or hostile in front of it. */
    @Test
    void should_NotTakeTheAnswer_when_ItIsFarLongerThanIdentitySends() {
        connect();

        assertThatThrownBy(() -> velodeIdentity.verify("oversized-token"))
            .isInstanceOf(IdentityUnavailableException.class)
            .hasMessage("Velode Identity answered with more than 65536 bytes");
        assertThat(velodeIdentity.verify("valid-token")).isPresent();
    }

    /**
     * Identity starts a provider sign-in for the application's own callback, trades what the provider returns and
     * answers like the other steps; a session it issues is confirmed like theirs before the application gets it.
     */
    @Test
    void should_SignInWithAProviderOnTheApplicationsOwnPage_when_IdentityDecidesEveryStep() {
        providerSignIn = true;
        assertThat(velodeIdentity.startOAuthLogin("google", BROWSER, null).error()).isEqualTo(LoginStep.NOT_CONNECTED);
        connect();

        assertThat(velodeIdentity.loginOptions()).hasValueSatisfying(options ->
            assertThat(options.providers()).containsExactly("google"));
        OAuthStart started = velodeIdentity.startOAuthLogin("google", BROWSER, "solved-token");
        assertThat(started.failed()).isFalse();
        assertThat(started.flow()).isEqualTo(new LoginFlow(UUID.fromString(FLOW_ID), FLOW_SECRET));
        assertThat(started.authorizationUrl()).isEqualTo("https://accounts.google.com/o/oauth2/v2/auth?state=" + OAUTH_STATE);
        assertThat(started.toString()).doesNotContain(FLOW_SECRET, OAUTH_STATE);
        assertThat(requests.getLast()).contains("\"appSlug\":\"lista\"", "\"provider\":\"google\"",
            "\"redirectUri\":\"https://lista.velode.io/velode-identity/oauth/callback\"",
            "\"clientAddress\":\"" + BROWSER_ADDRESS + "\"", "\"turnstileToken\":\"solved-token\"");

        LoginStep done = velodeIdentity.completeOAuthLogin(
            started.flow(), OAUTH_STATE, "done-code", null, "https://accounts.google.com", BROWSER);
        assertThat(done.next()).isEqualTo(LoginStep.Next.DONE);
        assertThat(done.session().token()).isEqualTo("valid-token");
        assertThat(requests.get(requests.size() - 2)).contains("\"state\":\"" + OAUTH_STATE + "\"",
            "\"code\":\"done-code\"", "\"iss\":\"https://accounts.google.com\"", "\"clientAddress\":\"" + BROWSER_ADDRESS + "\"")
            .doesNotContain("\"error\"");
        assertThat(requests.getLast()).contains("\"token\":\"valid-token\"");

        LoginStep totp = velodeIdentity.completeOAuthLogin(started.flow(), OAUTH_STATE, "totp-code", null, null, BROWSER);
        assertThat(totp.next()).isEqualTo(LoginStep.Next.TOTP);
        assertThat(totp.flow()).isEqualTo(started.flow());
        assertThat(velodeIdentity.submitAuthenticatorCode(totp.flow(), "123456", BROWSER, null).next())
            .isEqualTo(LoginStep.Next.DONE);

        assertThat(velodeIdentity.completeOAuthLogin(started.flow(), OAUTH_STATE, null, "access_denied", null, BROWSER)
            .error()).isEqualTo("OAUTH_CANCELLED");
        assertThat(velodeIdentity.completeOAuthLogin(started.flow(), "another-state", "done-code", null, null, BROWSER)
            .error()).isEqualTo("NO_FLOW");
        assertThat(velodeIdentity.completeOAuthLogin(null, OAUTH_STATE, "done-code", null, null, BROWSER).error())
            .isEqualTo("NO_FLOW");
    }

    /** The provider's page receives the user's sign-in, so the connector sends no browser there over plain HTTP. */
    @Test
    void should_RefuseProviderSignIn_when_IdentityNamesNoUsableHttpsAddressOrProvider() {
        providerSignIn = true;
        connect();

        assertThat(velodeIdentity.startOAuthLogin("plain", BROWSER, null).error()).isEqualTo(LoginStep.LOGIN_FAILED);
        assertThat(velodeIdentity.startOAuthLogin("github", BROWSER, null).error()).isEqualTo("PROVIDER_UNAVAILABLE");
        requests.clear();
        for (String provider : new String[] {null, "", "Google", "google\"", "a".repeat(33), "google/../x"}) {
            assertThat(velodeIdentity.startOAuthLogin(provider, BROWSER, null).error()).as(provider)
                .isEqualTo("VALIDATION_ERROR");
        }
        assertThat(requests).isEmpty();
    }

    /** The page goes through the connector alone: start, the provider's return and the session cookie. */
    @Test
    void should_SignInThroughTheConnectorsAddresses_when_ProviderReturnsTheBrowser() throws Exception {
        providerSignIn = true;
        connect();
        VelodeIdentityFilter filter = filter();

        assertThat(flow(filter, "GET", "options", null, null).getContentAsString())
            .isEqualTo("{\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"providers\":[\"google\"],\"passkeys\":false}");
        MockHttpServletResponse started = flow(filter, "POST", "oauth-start",
            "{\"provider\":\"google\",\"returnTo\":\"/calendar\"}", null);
        assertThat(started.getStatus()).isEqualTo(200);
        assertThat(started.getContentAsString()).isEqualTo("{\"next\":\"REDIRECT\",\"url\":"
            + "\"https://accounts.google.com/o/oauth2/v2/auth?state=" + OAUTH_STATE + "\"}");

        MockHttpServletRequest callback = new MockHttpServletRequest("GET", VelodeIdentity.OAUTH_CALLBACK_PATH);
        callback.setCookies(started.getCookie("velode_identity_flow"));
        callback.addHeader("Sec-Fetch-Site", "cross-site");
        callback.setParameter("state", OAUTH_STATE);
        callback.setParameter("code", "done-code");
        MockHttpServletResponse signedIn = send(filter, callback);

        assertThat(signedIn.getStatus()).isEqualTo(303);
        assertThat(signedIn.getHeader("Location")).isEqualTo("/calendar");
        assertThat(signedIn.getCookie(VelodeIdentity.SESSION_COOKIE).getValue()).isEqualTo("valid-token");
        assertThat(signedIn.getCookie("velode_identity_flow").getMaxAge()).isZero();

        MockHttpServletResponse plain = flow(filter, "POST", "oauth-start", "{\"provider\":\"plain\"}", null);
        assertThat(plain.getStatus()).isEqualTo(503);
        assertThat(plain.getContentAsString()).isEqualTo("{\"error\":\"IDENTITY_UNAVAILABLE\"}");
        assertThat(plain.getCookie("velode_identity_flow")).isNull();
        MockHttpServletResponse unknown = flow(filter, "POST", "oauth-start", "{\"provider\":\"github\"}", null);
        assertThat(unknown.getStatus()).isEqualTo(400);
        assertThat(unknown.getContentAsString()).isEqualTo("{\"error\":\"PROVIDER_UNAVAILABLE\"}");
    }

    /** An application updated before Identity keeps working, and its provider buttons answer like Identity is away. */
    @Test
    void should_AnswerUnavailable_when_IdentityHasNoProviderSignInSteps() throws Exception {
        connect();
        VelodeIdentityFilter filter = filter();

        assertThat(velodeIdentity.loginOptions()).hasValueSatisfying(options ->
            assertThat(options.providers()).isEmpty());
        assertThat(velodeIdentity.startOAuthLogin("google", BROWSER, null).error()).isEqualTo("Not Found");
        MockHttpServletResponse refused = flow(filter, "POST", "oauth-start", "{\"provider\":\"google\"}", null);
        assertThat(refused.getStatus()).isEqualTo(503);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"IDENTITY_UNAVAILABLE\"}");
        assertThat(refused.getCookie("velode_identity_flow")).isNull();
    }

    /**
     * An account with a security key signs in on the application's own page: Identity says which second factors the
     * account can give, hands out what the browser signs and takes what it signed. The session it issues is confirmed
     * like any other before the application gets it.
     */
    @Test
    void should_SignInWithASecurityKeyOnTheApplicationsOwnPage_when_IdentityDecidesEveryStep() {
        LoginFlow flow = new LoginFlow(UUID.fromString(FLOW_ID), FLOW_SECRET);
        assertThat(velodeIdentity.securityKeyOptions(flow, BROWSER).error()).isEqualTo(LoginStep.NOT_CONNECTED);
        assertThat(velodeIdentity.submitSecurityKey(flow, CREDENTIAL, BROWSER, null).error())
            .isEqualTo(LoginStep.NOT_CONNECTED);
        connect();
        secondFactorAnswer = "{\"next\":\"SECURITY_KEY\",\"methods\":[\"TOTP\",\"SECURITY_KEY\"]}";

        LoginStep asked = velodeIdentity.submitLoginCode(
            velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow(), "66666666", BROWSER);
        assertThat(asked).isEqualTo(
            new LoginStep(LoginStep.Next.SECURITY_KEY, flow, null, null, List.of("TOTP", "SECURITY_KEY"), null));
        assertThat(asked.failed()).isFalse();

        // Identity names no second factor with the options, so the one it asks for is the only one of this step.
        LoginStep offered = velodeIdentity.securityKeyOptions(asked.flow(), BROWSER);
        assertThat(offered).isEqualTo(
            new LoginStep(LoginStep.Next.SECURITY_KEY, flow, null, null, List.of("SECURITY_KEY"), KEY_OPTIONS));
        assertThat(offered.toString()).doesNotContain(FLOW_SECRET);
        assertThat(sentTo("/login-flow/security-key-options")).isEqualTo(Map.of("appSlug", "lista",
            "clientAddress", BROWSER_ADDRESS, "userAgent", USER_AGENT, "flowId", FLOW_ID, "flowSecret", FLOW_SECRET));

        assertThat(velodeIdentity.submitSecurityKey(flow, "{}", BROWSER, null).error()).isEqualTo("INVALID_CREDENTIAL");
        LoginStep done = velodeIdentity.submitSecurityKey(flow, CREDENTIAL, BROWSER, null);
        assertThat(done.next()).isEqualTo(LoginStep.Next.DONE);
        assertThat(done.session().token()).isEqualTo("valid-token");
        assertThat(done.session().user().userId()).hasToString(USER_ID);
        assertThat(done.session().expiresAt()).isEqualTo(NOW.plus(Duration.ofDays(1)));
        assertThat(done.flow()).isNull();
        assertThat(done.methods()).isEmpty();
        assertThat(done.options()).isNull();
        // No Turnstile token is sent while the page has none.
        assertThat(sentTo("/login-flow/security-key")).isEqualTo(Map.of("appSlug", "lista", "credential", CREDENTIAL,
            "clientAddress", BROWSER_ADDRESS, "userAgent", USER_AGENT, "flowId", FLOW_ID, "flowSecret", FLOW_SECRET));
        assertThat(paths.getLast()).isEqualTo("/verify");
        assertThat(requests.getLast()).contains("\"token\":\"valid-token\"");

        LoginStep disowned = velodeIdentity.submitSecurityKey(flow, DISOWNED_CREDENTIAL, BROWSER, null);
        assertThat(disowned.error()).isEqualTo(LoginStep.LOGIN_FAILED);
        assertThat(disowned.session()).isNull();
        assertThat(velodeIdentity.securityKeyOptions(new LoginFlow(flow.id(), "another-secret"), BROWSER).error())
            .isEqualTo("NO_FLOW");
        assertThat(velodeIdentity.submitSecurityKey(new LoginFlow(UUID.randomUUID(), FLOW_SECRET), CREDENTIAL, BROWSER, null)
            .error()).isEqualTo("NO_FLOW");
    }

    /**
     * A security key that is not accepted counts as a wrong authenticator code does, so after some of them Identity
     * asks for the same Turnstile token: the connector sends the one the page solved, and none while it has none.
     * A passkey sign-in takes no token at all.
     */
    @Test
    void should_SendTheTurnstileTokenWithWhatTheSecurityKeySigned_when_IdentityAsksForOne() throws Exception {
        connect();
        passkeys = "true";
        LoginFlow flow = velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow();

        assertThat(velodeIdentity.submitSecurityKey(flow, GUARDED_CREDENTIAL, BROWSER, null).error())
            .isEqualTo("TURNSTILE_REJECTED");
        assertThat(sentTo("/login-flow/security-key")).doesNotContainKey("turnstileToken");
        LoginStep done = velodeIdentity.submitSecurityKey(flow, GUARDED_CREDENTIAL, BROWSER, "solved-token");
        assertThat(done.next()).isEqualTo(LoginStep.Next.DONE);
        assertThat(sentTo("/login-flow/security-key")).isEqualTo(Map.of("appSlug", "lista",
            "credential", GUARDED_CREDENTIAL, "turnstileToken", "solved-token", "clientAddress", BROWSER_ADDRESS,
            "userAgent", USER_AGENT, "flowId", FLOW_ID, "flowSecret", FLOW_SECRET));

        VelodeIdentityFilter filter = filter();
        Cookie flowCookie = flow(filter, "POST", "start", "{\"email\":\"user@velode.io\"}", null)
            .getCookie("velode_identity_flow");
        String guarded = "\"credential\":" + quoted(GUARDED_CREDENTIAL);
        MockHttpServletResponse asked = flow(filter, "POST", "security-key", "{" + guarded + "}", flowCookie);
        assertThat(asked.getStatus()).isEqualTo(400);
        assertThat(asked.getContentAsString()).isEqualTo("{\"error\":\"TURNSTILE_REJECTED\"}");
        assertThat(asked.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
        assertThat(sentTo("/login-flow/security-key")).doesNotContainKey("turnstileToken");

        MockHttpServletResponse solved = flow(filter, "POST", "security-key",
            "{" + guarded + ",\"turnstileToken\":\"solved-token\"}", flowCookie);
        assertThat(solved.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(solved.getCookie(VelodeIdentity.SESSION_COOKIE).getValue()).isEqualTo("valid-token");
        assertThat(sentTo("/login-flow/security-key")).containsEntry("turnstileToken", "solved-token");

        Cookie passkeyFlow = flow(filter, "POST", "passkey-options", "{}", null).getCookie("velode_identity_flow");
        MockHttpServletResponse passkey = flow(filter, "POST", "passkey",
            "{\"credential\":" + quoted(CREDENTIAL) + ",\"turnstileToken\":\"solved-token\"}", passkeyFlow);
        assertThat(passkey.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(sentTo("/login-flow/passkey")).doesNotContainKey("turnstileToken");
    }

    /**
     * Identity names the second factors the account can give on the page; only the ones a page can ask for are
     * taken, in Identity's order. One that names none, as an Identity before security keys on an application's page
     * does, or names them in no list, offers only the one it asks for. The emailed code and a provider's return read
     * the answer alike, and the flow in progress goes on.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "{\"next\":\"TOTP\"}                                               | TOTP         | TOTP",
        "{\"next\":\"SECURITY_KEY\"}                                       | SECURITY_KEY | SECURITY_KEY",
        "{\"next\":\"TOTP\",\"methods\":[\"TOTP\"]}                        | TOTP         | TOTP",
        "{\"next\":\"SECURITY_KEY\",\"methods\":[\"SECURITY_KEY\"]}        | SECURITY_KEY | SECURITY_KEY",
        "{\"next\":\"TOTP\",\"methods\":[\"TOTP\",\"SECURITY_KEY\"]}       | TOTP         | TOTP,SECURITY_KEY",
        "{\"next\":\"SECURITY_KEY\",\"methods\":[\"TOTP\",\"SECURITY_KEY\"]} | SECURITY_KEY | TOTP,SECURITY_KEY",
        "{\"next\":\"SECURITY_KEY\",\"methods\":[\"SECURITY_KEY\",\"TOTP\"]} | SECURITY_KEY | SECURITY_KEY,TOTP",
        "{\"next\":\"SECURITY_KEY\",\"methods\":[]}                        | SECURITY_KEY | SECURITY_KEY",
        "{\"next\":\"TOTP\",\"methods\":[\"SMS\",\"TOTP\",\"PASSKEY\",\"SECURITY_KEY\",\"DONE\",\"EMAIL_CODE\"]} | TOTP | TOTP,SECURITY_KEY",
        "{\"next\":\"SECURITY_KEY\",\"methods\":[\"totp\",\"Security_Key\",\" TOTP\",\"TOTP \",\"SECURITY-KEY\",\"\"]} | SECURITY_KEY | SECURITY_KEY",
        "{\"next\":\"TOTP\",\"methods\":[\"SMS\",\"WEBAUTHN\"]}             | TOTP         | TOTP",
        "{\"next\":\"TOTP\",\"methods\":[\"TOTP\",7,true,null,[\"SECURITY_KEY\"],{\"name\":\"SECURITY_KEY\"}]} | TOTP | TOTP",
        "{\"next\":\"TOTP\",\"methods\":[\"x&error=LOCKED\",\"TOTP,SECURITY_KEY\",\"TOTP\"]} | TOTP | TOTP",
        "{\"next\":\"SECURITY_KEY\",\"methods\":\"TOTP,SECURITY_KEY\"}     | SECURITY_KEY | SECURITY_KEY",
        "{\"next\":\"TOTP\",\"methods\":\"SECURITY_KEY\"}                  | TOTP         | TOTP",
        "{\"next\":\"TOTP\",\"methods\":{\"TOTP\":true,\"SECURITY_KEY\":true}} | TOTP     | TOTP",
        "{\"next\":\"SECURITY_KEY\",\"methods\":true}                      | SECURITY_KEY | SECURITY_KEY",
        "{\"next\":\"SECURITY_KEY\",\"methods\":7}                         | SECURITY_KEY | SECURITY_KEY",
        "{\"next\":\"TOTP\",\"methods\":null}                              | TOTP         | TOTP"
    })
    void should_OfferOnlyTheSecondFactorsAPageCanAskFor(String answer, String next, String methods) {
        providerSignIn = true;
        connect();
        secondFactorAnswer = answer;
        LoginFlow flow = velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow();
        LoginStep expected = new LoginStep(
            LoginStep.Next.valueOf(next), flow, null, null, List.of(methods.split(",")), null);

        LoginStep emailed = velodeIdentity.submitLoginCode(flow, "66666666", BROWSER);
        OAuthStart started = velodeIdentity.startOAuthLogin("google", BROWSER, null);
        LoginStep returned = velodeIdentity.completeOAuthLogin(
            started.flow(), OAUTH_STATE, "second-factor-code", null, null, BROWSER);

        assertThat(emailed).isEqualTo(expected);
        assertThat(emailed.failed()).isFalse();
        assertThat(returned).isEqualTo(expected);
    }

    /** What Identity gives the browser to sign may come with the second factors it names; a step keeps both. */
    @Test
    void should_KeepTheOptionsOfAStepThatAlsoNamesTheSecondFactors() throws Exception {
        connect();
        secondFactorAnswer = "{\"next\":\"SECURITY_KEY\",\"methods\":[\"SECURITY_KEY\",\"TOTP\"],\"options\":"
            + quoted(KEY_OPTIONS) + "}";
        LoginFlow flow = velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow();

        assertThat(velodeIdentity.submitLoginCode(flow, "66666666", BROWSER)).isEqualTo(new LoginStep(
            LoginStep.Next.SECURITY_KEY, flow, null, null, List.of("SECURITY_KEY", "TOTP"), KEY_OPTIONS));

        VelodeIdentityFilter filter = filter();
        Cookie flowCookie = flow(filter, "POST", "start", "{\"email\":\"user@velode.io\"}", null)
            .getCookie("velode_identity_flow");
        MockHttpServletResponse asked = flow(filter, "POST", "code", "{\"code\":\"66666666\"}", flowCookie);
        assertThat(asked.getContentAsString()).isEqualTo(
            "{\"next\":\"SECURITY_KEY\",\"methods\":[\"SECURITY_KEY\",\"TOTP\"],\"options\":" + quoted(KEY_OPTIONS) + "}");
        assertThat(answer(asked)).containsEntry("options", KEY_OPTIONS);
    }

    /** A second factor continues a flow, so an answer that asks for one where no flow is in progress is no step. */
    @ParameterizedTest
    @ValueSource(strings = {"TOTP", "SECURITY_KEY"})
    void should_FailTheSignIn_when_IdentityAsksForASecondFactorWithoutAFlowInProgress(String next) {
        connect();
        passkeyStartAnswer = "{\"next\":\"" + next + "\",\"methods\":[\"" + next + "\"],\"options\":\"{}\"}";

        LoginStep step = velodeIdentity.startPasskeyLogin(BROWSER);

        assertThat(step.failed()).isTrue();
        assertThat(step.error()).isEqualTo(LoginStep.LOGIN_FAILED);
        assertThat(step.next()).isNull();
        assertThat(step.flow()).isNull();
        assertThat(step.methods()).isEmpty();
        assertThat(step.options()).isNull();
    }

    /**
     * A passkey signs in on the application's own page with no email first: Identity starts a flow with what the
     * browser signs, takes what it signed and issues a session, confirmed like any other.
     */
    @Test
    void should_SignInWithAPasskeyOnTheApplicationsOwnPage_when_IdentityDecidesEveryStep() {
        LoginFlow flow = new LoginFlow(UUID.fromString(FLOW_ID), FLOW_SECRET);
        assertThat(velodeIdentity.startPasskeyLogin(BROWSER).error()).isEqualTo(LoginStep.NOT_CONNECTED);
        assertThat(velodeIdentity.submitPasskey(flow, CREDENTIAL, BROWSER).error()).isEqualTo(LoginStep.NOT_CONNECTED);
        connect();

        // Identity offers no passkeys to an application outside the organization's application domains.
        assertThat(velodeIdentity.loginOptions())
            .contains(new LoginOptions("site-key", "identity_start", null, List.of(), false));
        LoginStep unavailable = velodeIdentity.startPasskeyLogin(BROWSER);
        assertThat(unavailable.error()).isEqualTo("PASSKEYS_UNAVAILABLE");
        assertThat(unavailable.flow()).isNull();
        assertThat(unavailable.options()).isNull();

        passkeys = "true";
        assertThat(velodeIdentity.loginOptions())
            .contains(new LoginOptions("site-key", "identity_start", null, List.of(), true));
        LoginStep started = velodeIdentity.startPasskeyLogin(BROWSER);
        assertThat(started).isEqualTo(new LoginStep(LoginStep.Next.PASSKEY, flow, null, null, List.of(), KEY_OPTIONS));
        assertThat(started.failed()).isFalse();
        assertThat(started.toString()).doesNotContain(FLOW_SECRET);
        // Starting names no flow: Identity makes one.
        assertThat(sentTo("/login-flow/passkey-options")).isEqualTo(Map.of("appSlug", "lista",
            "clientAddress", BROWSER_ADDRESS, "userAgent", USER_AGENT));

        assertThat(velodeIdentity.submitPasskey(started.flow(), "{}", BROWSER).error()).isEqualTo("INVALID_CREDENTIAL");
        LoginStep done = velodeIdentity.submitPasskey(started.flow(), CREDENTIAL, BROWSER);
        assertThat(done.next()).isEqualTo(LoginStep.Next.DONE);
        assertThat(done.session().token()).isEqualTo("valid-token");
        assertThat(done.session().user().userId()).hasToString(USER_ID);
        assertThat(done.flow()).isNull();
        assertThat(done.methods()).isEmpty();
        assertThat(done.options()).isNull();
        assertThat(sentTo("/login-flow/passkey")).isEqualTo(Map.of("appSlug", "lista", "credential", CREDENTIAL,
            "clientAddress", BROWSER_ADDRESS, "userAgent", USER_AGENT, "flowId", FLOW_ID, "flowSecret", FLOW_SECRET));
        assertThat(paths.getLast()).isEqualTo("/verify");
        assertThat(requests.getLast()).contains("\"token\":\"valid-token\"");

        LoginStep disowned = velodeIdentity.submitPasskey(flow, DISOWNED_CREDENTIAL, BROWSER);
        assertThat(disowned.error()).isEqualTo(LoginStep.LOGIN_FAILED);
        assertThat(disowned.session()).isNull();
        assertThat(velodeIdentity.submitPasskey(new LoginFlow(UUID.randomUUID(), FLOW_SECRET), CREDENTIAL, BROWSER).error())
            .isEqualTo("NO_FLOW");
    }

    /**
     * A passkey sign-in goes on only with the flow Identity started and what the browser signs: an answer without
     * either, or that is no start of a passkey sign-in, fails the sign-in, and the page keeps no flow of it.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "{}",
        "{\"next\":\"PASSKEY\"}",
        "{\"next\":\"PASSKEY\",\"flowId\":\"ID\",\"flowSecret\":\"SECRET\"}",
        "{\"next\":\"PASSKEY\",\"options\":\"{}\"}",
        "{\"next\":\"PASSKEY\",\"flowSecret\":\"SECRET\",\"options\":\"{}\"}",
        "{\"next\":\"PASSKEY\",\"flowId\":\"ID\",\"options\":\"{}\"}",
        "{\"next\":\"PASSKEY\",\"flowId\":\"not-a-uuid\",\"flowSecret\":\"SECRET\",\"options\":\"{}\"}",
        "{\"next\":\"PASSKEY\",\"flowId\":\"\",\"flowSecret\":\"SECRET\",\"options\":\"{}\"}",
        "{\"next\":\"PASSKEY\",\"flowId\":[\"ID\"],\"flowSecret\":\"SECRET\",\"options\":\"{}\"}",
        "{\"next\":\"passkey\",\"flowId\":\"ID\",\"flowSecret\":\"SECRET\",\"options\":\"{}\"}",
        "{\"next\":\"HOSTED_LOGIN\",\"flowId\":\"ID\",\"flowSecret\":\"SECRET\",\"options\":\"{}\"}",
        "{\"flowId\":\"ID\",\"flowSecret\":\"SECRET\",\"options\":\"{}\"}"
    })
    void should_FailThePasskeySignIn_when_IdentityStartsItWithoutAFlowOrOptions(String answer) throws Exception {
        connect();
        passkeyStartAnswer = answer.replace("\"ID\"", "\"" + FLOW_ID + "\"").replace("\"SECRET\"", "\"" + FLOW_SECRET + "\"");

        assertPasskeySignInFails();
    }

    /**
     * The flow's secret goes in the flow cookie, where dots separate it from what follows, and back to Identity: one
     * that is not a secret as Identity makes them, as a provider sign-in's start also requires, starts no sign-in.
     */
    @ParameterizedTest
    @ValueSource(strings = {"", " ", "bad secret", "bad.secret", "SECRET.google.Lw", "secret=", "sec/ret+", "sécret",
        "LONG"})
    void should_FailThePasskeySignIn_when_IdentityNamesAFlowSecretThatIsNotOne(String secret) throws Exception {
        connect();
        String named = secret.replace("SECRET", FLOW_SECRET).replace("LONG", "F".repeat(257));
        passkeyStartAnswer = "{\"next\":\"PASSKEY\",\"flowId\":\"" + FLOW_ID + "\",\"flowSecret\":" + quoted(named)
            + ",\"options\":" + quoted(KEY_OPTIONS) + "}";

        assertPasskeySignInFails();
    }

    /** JSON says "no options" with a null as well as by leaving them out. */
    @Test
    void should_FailThePasskeySignIn_when_IdentitysOptionsAreNull() throws Exception {
        connect();
        passkeyStartAnswer = "{\"next\":\"PASSKEY\",\"flowId\":\"" + FLOW_ID + "\",\"flowSecret\":\"" + FLOW_SECRET
            + "\",\"options\":null}";

        assertPasskeySignInFails();
    }

    /** Identity's flow secrets are base64url text of up to 256 characters; any of them starts the sign-in. */
    @ParameterizedTest
    @ValueSource(strings = {"A", "a-Z_09", "LONGEST"})
    void should_StartThePasskeySignIn_when_TheFlowSecretIsOneIdentityMakes(String secret) throws Exception {
        connect();
        String named = secret.replace("LONGEST", "-_".repeat(128));
        passkeyStartAnswer = "{\"next\":\"PASSKEY\",\"flowId\":\"" + FLOW_ID + "\",\"flowSecret\":\"" + named
            + "\",\"options\":" + quoted(KEY_OPTIONS) + "}";

        LoginStep started = velodeIdentity.startPasskeyLogin(BROWSER);
        MockHttpServletResponse answered = flow(filter(), "POST", "passkey-options", "{}", null);

        assertThat(started).isEqualTo(new LoginStep(
            LoginStep.Next.PASSKEY, new LoginFlow(UUID.fromString(FLOW_ID), named), null, null, List.of(), KEY_OPTIONS));
        assertThat(answered.getStatus()).isEqualTo(200);
        assertThat(answered.getCookie("velode_identity_flow").getValue()).isEqualTo(FLOW_ID + "." + named);
    }

    /** No passkey sign-in started, for the application and for the page alike: no flow is kept and nobody signs in. */
    private void assertPasskeySignInFails() throws Exception {
        LoginStep step = velodeIdentity.startPasskeyLogin(BROWSER);
        MockHttpServletResponse answered = flow(filter(), "POST", "passkey-options", "{}", null);

        assertThat(step).isEqualTo(new LoginStep(null, null, null, LoginStep.LOGIN_FAILED));
        assertThat(step.failed()).isTrue();
        assertThat(answered.getContentAsString()).isEqualTo("{\"error\":\"LOGIN_FAILED\"}");
        assertThat(answered.getStatus()).isEqualTo(503);
        assertThat(answered.getCookies()).isEmpty();
    }

    /**
     * Identity says whether the page may offer a passkey sign-in, and only its JSON {@code true} is a yes. One that
     * does not say, as an Identity before passkeys on an application's page does not, offers none.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', nullValues = "ABSENT", value = {
        "ABSENT | false",
        "true   | true",
        "false  | false",
        "null   | false",
        "1      | false",
        "\"yes\" | false",
        "[true] | false",
        "{\"offered\":true} | false"
    })
    void should_OfferPasskeysOnlyWhenIdentitySaysSo(String told, boolean offered) throws Exception {
        connect();
        passkeys = told;

        assertThat(velodeIdentity.loginOptions())
            .contains(new LoginOptions("site-key", "identity_start", null, List.of(), offered));
        MockHttpServletResponse options = flow(filter(), "GET", "options", null, null);
        assertThat(options.getContentAsString()).isEqualTo("{\"turnstileSiteKey\":\"site-key\","
            + "\"turnstileAction\":\"identity_start\",\"providers\":[],\"passkeys\":" + offered + "}");
        assertThat(answer(options)).containsEntry("passkeys", offered);
    }

    /**
     * The options travel as text from Identity to the page, and the credential back, inside two JSON documents each.
     * Neither is changed on the way, whatever quotes, backslashes or control characters it holds, and every document
     * the connector writes stays JSON.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "{\"challenge\":\"a\\\"b\",\"extensions\":{\"appid\":\"https:\\/\\/velode.io\\\\\"},\"list\":[1,2,{\"a\":\"b,c\"}]}",
        "{quote \" backslash \\ both \\\" \\\\ escapes \\n \\u0041 \\/",
        "{\",\"next\":\"DONE\",\"error\":\"",
        "{ends with a backslash \\",
        "{ends with a quote \"",
        "{line\nbreak\rreturn\ttab\bbackspace\fform feed \u0001\u001f\u007f",
        "{café 中 😀   </script>"
    })
    void should_PassTheOptionsAndTheCredentialThroughUnchanged(String text) throws Exception {
        connect();
        passkeys = "true";
        keyOptions = text;
        LoginFlow flow = velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow();

        assertThat(velodeIdentity.securityKeyOptions(flow, BROWSER).options()).isEqualTo(text);
        assertThat(velodeIdentity.startPasskeyLogin(BROWSER).options()).isEqualTo(text);
        velodeIdentity.submitSecurityKey(flow, text, BROWSER, null);
        assertThat(sentTo("/login-flow/security-key")).containsEntry("credential", text);
        velodeIdentity.submitPasskey(flow, text, BROWSER);
        assertThat(sentTo("/login-flow/passkey")).containsEntry("credential", text);
        requests.clear();
        paths.clear();

        VelodeIdentityFilter filter = filter();
        MockHttpServletResponse started = flow(filter, "POST", "passkey-options", "{}", null);
        assertThat(started.getStatus()).isEqualTo(200);
        assertThat(answer(started)).containsOnlyKeys("next", "options").containsEntry("next", "PASSKEY")
            .containsEntry("options", text);
        Cookie flowCookie = started.getCookie("velode_identity_flow");
        MockHttpServletResponse offered = flow(filter, "POST", "security-key-options", "{}", flowCookie);
        assertThat(offered.getStatus()).isEqualTo(200);
        assertThat(answer(offered)).containsOnlyKeys("next", "methods", "options").containsEntry("next", "SECURITY_KEY")
            .containsEntry("methods", List.of("SECURITY_KEY")).containsEntry("options", text);

        String page = "{\"credential\":" + quoted(text) + "}";
        assertThat(flow(filter, "POST", "security-key", page, flowCookie).getContentAsString())
            .isEqualTo("{\"error\":\"INVALID_CREDENTIAL\"}");
        assertThat(sentTo("/login-flow/security-key")).containsEntry("credential", text)
            .containsEntry("flowId", FLOW_ID).containsEntry("flowSecret", FLOW_SECRET);
        assertThat(flow(filter, "POST", "passkey", page, flowCookie).getContentAsString())
            .isEqualTo("{\"error\":\"INVALID_CREDENTIAL\"}");
        assertThat(sentTo("/login-flow/passkey")).containsEntry("credential", text)
            .containsEntry("flowId", FLOW_ID).containsEntry("flowSecret", FLOW_SECRET);
    }

    /**
     * The page goes through the connector alone for a security key: the code step says what the account can give,
     * the flow stays in its cookie, and only what Identity accepts sets the session cookie.
     */
    @Test
    void should_UseTheSecurityKeyThroughTheConnectorsSteps_when_TheAccountHasOne() throws Exception {
        connect();
        VelodeIdentityFilter filter = filter();
        secondFactorAnswer = "{\"next\":\"SECURITY_KEY\",\"methods\":[\"TOTP\",\"SECURITY_KEY\"]}";

        Cookie flowCookie = flow(filter, "POST", "start", "{\"email\":\"user@velode.io\"}", null)
            .getCookie("velode_identity_flow");
        MockHttpServletResponse asked = flow(filter, "POST", "code", "{\"code\":\"66666666\"}", flowCookie);
        assertThat(asked.getStatus()).isEqualTo(200);
        assertThat(asked.getContentAsString()).isEqualTo("{\"next\":\"SECURITY_KEY\",\"methods\":[\"TOTP\",\"SECURITY_KEY\"]}");
        assertThat(asked.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
        assertThat(asked.getCookie("velode_identity_flow").getValue()).isEqualTo(FLOW_ID + "." + FLOW_SECRET);

        MockHttpServletResponse offered = flow(filter, "POST", "security-key-options", "{}", flowCookie);
        assertThat(offered.getStatus()).isEqualTo(200);
        assertThat(offered.getContentAsString()).isEqualTo(
            "{\"next\":\"SECURITY_KEY\",\"methods\":[\"SECURITY_KEY\"],\"options\":" + quoted(KEY_OPTIONS) + "}");
        assertThat(offered.getCookie("velode_identity_flow").getValue()).isEqualTo(FLOW_ID + "." + FLOW_SECRET);
        assertThat(sentTo("/login-flow/security-key-options")).isEqualTo(Map.of("appSlug", "lista",
            "clientAddress", BROWSER_ADDRESS, "userAgent", USER_AGENT, "flowId", FLOW_ID, "flowSecret", FLOW_SECRET));

        MockHttpServletResponse wrong = flow(filter, "POST", "security-key", "{\"credential\":\"{}\"}", flowCookie);
        assertThat(wrong.getStatus()).isEqualTo(400);
        assertThat(wrong.getContentAsString()).isEqualTo("{\"error\":\"INVALID_CREDENTIAL\"}");
        assertThat(wrong.getCookies()).isEmpty();

        MockHttpServletResponse done = flow(filter, "POST", "security-key",
            "{\"credential\":" + quoted(CREDENTIAL) + "}", flowCookie);
        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(done.getCookie(VelodeIdentity.SESSION_COOKIE)).satisfies(session -> {
            assertThat(session.getValue()).isEqualTo("valid-token");
            assertThat(session.isHttpOnly()).isTrue();
        });
        assertThat(done.getCookie("velode_identity_flow").getMaxAge()).isZero();
        assertThat(sentTo("/login-flow/security-key")).isEqualTo(Map.of("appSlug", "lista", "credential", CREDENTIAL,
            "clientAddress", BROWSER_ADDRESS, "userAgent", USER_AGENT, "flowId", FLOW_ID, "flowSecret", FLOW_SECRET));

        MockHttpServletResponse disowned = flow(filter, "POST", "security-key",
            "{\"credential\":" + quoted(DISOWNED_CREDENTIAL) + "}", flowCookie);
        assertThat(disowned.getStatus()).isEqualTo(503);
        assertThat(disowned.getContentAsString()).isEqualTo("{\"error\":\"LOGIN_FAILED\"}");
        assertThat(disowned.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
    }

    /** The page goes through the connector alone for a passkey too: options, the start, the answer and the cookies. */
    @Test
    void should_SignInWithAPasskeyThroughTheConnectorsSteps_when_IdentityOffersThem() throws Exception {
        connect();
        VelodeIdentityFilter filter = filter();

        MockHttpServletResponse refused = flow(filter, "POST", "passkey-options", "{}", null);
        assertThat(refused.getStatus()).isEqualTo(400);
        assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"PASSKEYS_UNAVAILABLE\"}");
        assertThat(refused.getCookies()).isEmpty();

        passkeys = "true";
        assertThat(flow(filter, "GET", "options", null, null).getContentAsString()).isEqualTo(
            "{\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"providers\":[],\"passkeys\":true}");
        MockHttpServletResponse started = flow(filter, "POST", "passkey-options", "{}", null);
        assertThat(started.getStatus()).isEqualTo(200);
        assertThat(started.getContentAsString())
            .isEqualTo("{\"next\":\"PASSKEY\",\"options\":" + quoted(KEY_OPTIONS) + "}");
        assertThat(started.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
        Cookie flowCookie = started.getCookie("velode_identity_flow");
        assertThat(flowCookie.getValue()).isEqualTo(FLOW_ID + "." + FLOW_SECRET);
        assertThat(flowCookie.isHttpOnly()).isTrue();
        assertThat(flowCookie.getSecure()).isTrue();
        assertThat(flowCookie.getMaxAge()).isEqualTo(1200);
        assertThat(sentTo("/login-flow/passkey-options")).isEqualTo(Map.of("appSlug", "lista",
            "clientAddress", BROWSER_ADDRESS, "userAgent", USER_AGENT));

        assertThat(flow(filter, "POST", "passkey", "{\"credential\":" + quoted(CREDENTIAL) + "}", null)
            .getContentAsString()).isEqualTo("{\"error\":\"NO_FLOW\"}");
        MockHttpServletResponse wrong = flow(filter, "POST", "passkey", "{\"credential\":\"{}\"}", flowCookie);
        assertThat(wrong.getStatus()).isEqualTo(400);
        assertThat(wrong.getContentAsString()).isEqualTo("{\"error\":\"INVALID_CREDENTIAL\"}");
        assertThat(wrong.getCookies()).isEmpty();

        MockHttpServletResponse done = flow(filter, "POST", "passkey",
            "{\"credential\":" + quoted(CREDENTIAL) + "}", flowCookie);
        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(done.getCookie(VelodeIdentity.SESSION_COOKIE).getValue()).isEqualTo("valid-token");
        assertThat(done.getCookie("velode_identity_flow").getMaxAge()).isZero();
        assertThat(sentTo("/login-flow/passkey")).isEqualTo(Map.of("appSlug", "lista", "credential", CREDENTIAL,
            "clientAddress", BROWSER_ADDRESS, "userAgent", USER_AGENT, "flowId", FLOW_ID, "flowSecret", FLOW_SECRET));
    }

    /**
     * A provider sign-in of an account with a security key returns to the application's sign-in page with the flow
     * cookie it started with, and the key finishes it there. Of what Identity names, only the second factors a page
     * can ask for reach the page's address.
     */
    @Test
    void should_GoOnWithTheSecurityKeyOnTheSignInPage_when_ProviderReturnsTheBrowser() throws Exception {
        providerSignIn = true;
        connect();
        VelodeIdentityFilter filter = filter();
        secondFactorAnswer = "{\"next\":\"SECURITY_KEY\","
            + "\"methods\":[\"TOTP\",\"x&error=LOCKED\",\"SECURITY_KEY\",\"TOTP,SECURITY_KEY\",\"https://evil.example\"]}";
        Cookie started = flow(filter, "POST", "oauth-start", "{\"provider\":\"google\",\"returnTo\":\"/calendar\"}", null)
            .getCookie("velode_identity_flow");
        MockHttpServletRequest callback = new MockHttpServletRequest("GET", VelodeIdentity.OAUTH_CALLBACK_PATH);
        callback.setCookies(started);
        callback.addHeader("Sec-Fetch-Site", "cross-site");
        callback.setParameter("state", OAUTH_STATE);
        callback.setParameter("code", "second-factor-code");

        MockHttpServletResponse asked = send(filter, callback);

        assertThat(asked.getStatus()).isEqualTo(303);
        assertThat(asked.getHeader("Location"))
            .isEqualTo("/login?step=security-key&methods=TOTP,SECURITY_KEY&returnTo=%2Fcalendar");
        assertThat(asked.getCookie(VelodeIdentity.SESSION_COOKIE)).isNull();
        Cookie kept = asked.getCookie("velode_identity_flow");
        assertThat(kept.getValue()).isEqualTo(started.getValue());
        assertThat(kept.getMaxAge()).isEqualTo(1200);

        assertThat(answer(flow(filter, "POST", "security-key-options", "{}", kept))).containsEntry("options", KEY_OPTIONS);
        MockHttpServletResponse done = flow(filter, "POST", "security-key",
            "{\"credential\":" + quoted(CREDENTIAL) + "}", kept);
        assertThat(done.getContentAsString()).isEqualTo("{\"next\":\"DONE\"}");
        assertThat(done.getCookie(VelodeIdentity.SESSION_COOKIE).getValue()).isEqualTo("valid-token");
        assertThat(done.getCookie("velode_identity_flow").getMaxAge()).isZero();

        // An account with one second factor has no choice to tell the page about.
        secondFactorAnswer = "{\"next\":\"SECURITY_KEY\",\"methods\":[\"SECURITY_KEY\"]}";
        assertThat(send(filter, callback).getHeader("Location")).isEqualTo("/login?step=security-key&returnTo=%2Fcalendar");
        secondFactorAnswer = "{\"next\":\"TOTP\",\"methods\":[\"TOTP\",\"SECURITY_KEY\"]}";
        assertThat(send(filter, callback).getHeader("Location"))
            .isEqualTo("/login?step=totp&methods=TOTP,SECURITY_KEY&returnTo=%2Fcalendar");
    }

    /**
     * An application updated before Identity keeps working: Identity offers no passkeys, names no second factors
     * but the one it asks for, and a page that asks for a key anyway gets a refusal, no flow and no session.
     */
    @Test
    void should_OfferNoKeys_when_IdentityHasNoSecurityKeyOrPasskeySteps() throws Exception {
        keySteps = false;
        connect();
        VelodeIdentityFilter filter = filter();

        assertThat(velodeIdentity.loginOptions()).hasValueSatisfying(options ->
            assertThat(options.passkeys()).isFalse());
        LoginFlow flow = velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow();
        assertThat(velodeIdentity.submitLoginCode(flow, "22222222", BROWSER))
            .isEqualTo(new LoginStep(LoginStep.Next.TOTP, flow, null, null, List.of("TOTP"), null));
        assertThat(velodeIdentity.startPasskeyLogin(BROWSER).failed()).isTrue();
        assertThat(velodeIdentity.securityKeyOptions(flow, BROWSER).failed()).isTrue();
        assertThat(velodeIdentity.submitSecurityKey(flow, CREDENTIAL, BROWSER, null).failed()).isTrue();
        assertThat(velodeIdentity.submitPasskey(flow, CREDENTIAL, BROWSER).failed()).isTrue();

        Cookie flowCookie = flow(filter, "POST", "start", "{\"email\":\"user@velode.io\"}", null)
            .getCookie("velode_identity_flow");
        assertThat(flow(filter, "POST", "code", "{\"code\":\"22222222\"}", flowCookie).getContentAsString())
            .isEqualTo("{\"next\":\"TOTP\",\"methods\":[\"TOTP\"]}");
        for (String step : new String[] {"security-key-options", "security-key", "passkey-options", "passkey"}) {
            MockHttpServletResponse refused = flow(filter, "POST", step,
                "{\"credential\":" + quoted(CREDENTIAL) + "}", "passkey-options".equals(step) ? null : flowCookie);

            assertThat(refused.getStatus()).as(step).isEqualTo(503);
            assertThat(answer(refused)).as(step).containsOnlyKeys("error");
            assertThat(refused.getCookies()).as(step).isEmpty();
        }
    }

    /**
     * Code written before security keys builds its steps as before: none names a second factor or holds options.
     * The second factors of a step are its own, whatever becomes of the list they were given in.
     */
    @Test
    void should_KeepAStepsSecondFactorsAsTheyWereGiven() {
        LoginFlow flow = new LoginFlow(UUID.fromString(FLOW_ID), FLOW_SECRET);

        LoginStep former = new LoginStep(LoginStep.Next.TOTP, flow, null, null);
        assertThat(former).isEqualTo(new LoginStep(LoginStep.Next.TOTP, flow, null, null, List.of(), null));
        assertThat(former.methods()).isEmpty();
        assertThat(former.options()).isNull();
        assertThat(new LoginStep(LoginStep.Next.TOTP, flow, null, null, null, null).methods()).isEmpty();
        assertThat(LoginStep.failed("INVALID_CREDENTIAL").methods()).isEmpty();
        assertThat(LoginStep.failed("INVALID_CREDENTIAL").options()).isNull();

        List<String> named = new ArrayList<>(List.of("TOTP"));
        LoginStep step = new LoginStep(LoginStep.Next.TOTP, flow, null, null, named, null);
        named.add("SECURITY_KEY");
        assertThat(step.methods()).containsExactly("TOTP");
        assertThatThrownBy(() -> step.methods().add("SECURITY_KEY")).isInstanceOf(UnsupportedOperationException.class);

        assertThat(LoginStep.METHODS).containsExactly("TOTP", "SECURITY_KEY");
        assertThat(LoginStep.Next.values()).extracting(Enum::name)
            .containsExactly("EMAIL_CODE", "TOTP", "SECURITY_KEY", "PASSKEY", "DONE");
    }

    private MockHttpServletResponse flow(
        VelodeIdentityFilter filter, String method, String step, String body, Cookie cookie
    ) throws Exception {
        MockHttpServletRequest request = flowRequest(method, step, body);
        if (cookie != null) {
            request.setCookies(cookie);
        }
        return send(filter, request);
    }

    private static MockHttpServletRequest flowRequest(String method, String step, String body) {
        return flowRequest(method, step, body, USER_AGENT);
    }

    /** A step of the sign-in page as a browser with the given {@code User-Agent} header, or with none, sends it. */
    private static MockHttpServletRequest flowRequest(String method, String step, String body, String userAgent) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/velode-identity/flow/" + step);
        request.setRemoteAddr(BROWSER_ADDRESS);
        if (userAgent != null) {
            request.addHeader("User-Agent", userAgent);
        }
        if (body != null) {
            request.setContentType("application/json");
            request.setContent(body.getBytes(StandardCharsets.UTF_8));
        }
        return request;
    }

    private static MockHttpServletResponse send(VelodeIdentityFilter filter, MockHttpServletRequest request)
        throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response;
    }

    private VelodeIdentityFilter filter() {
        return new VelodeIdentityFilter(velodeIdentity, properties().appOrigin(), "/login", "/");
    }

    /** What the connector last sent to a path of the organization's API. */
    private synchronized String lastSentTo(String path) {
        int index = paths.lastIndexOf(path);
        assertThat(index).as(path).isNotNegative();
        return requests.get(index);
    }

    /** The fields of what the connector last sent to a path of the organization's API. */
    private Map<String, Object> sentTo(String path) {
        return sent(lastSentTo(path));
    }

    /** The fields of a JSON answer of the connector's own steps. */
    private static Map<String, Object> answer(MockHttpServletResponse response) throws Exception {
        assertThat(response.getContentType()).startsWithIgnoringCase("application/json");
        return sent(response.getContentAsString(StandardCharsets.UTF_8));
    }

    private String host() {
        return "http://localhost:" + identity.getAddress().getPort();
    }

    /** Identity's address document, with the fields that are given. */
    private static String addresses(String organizationId, String apiUrl, String loginUrl) {
        List<String> fields = new ArrayList<>();
        if (organizationId != null) {
            fields.add("\"organizationId\":\"" + organizationId + "\"");
        }
        if (loginUrl != null) {
            fields.add("\"loginUrl\":\"" + loginUrl + "\"");
        }
        if (apiUrl != null) {
            fields.add("\"apiUrl\":\"" + apiUrl + "\"");
        }
        return "{\"success\":true,\"data\":{" + String.join(",", fields) + "}}";
    }

    private Optional<VelodeIdentity.IdentityUser> manager(
        java.util.function.Function<VelodeIdentity, Optional<VelodeIdentity.IdentityUser>> call
    ) {
        ConnectionManager restarted = manager();
        restarted.maintain();
        return call.apply(new VelodeIdentity(properties(), restarted, new IdentityClient(properties().url())));
    }

    private void connect() {
        connections.maintain();
        approve();
        connections.maintain();
        requests.clear();
        paths.clear();
    }

    /** An application checks its user on every request; Identity is asked once while its answer is fresh. */
    @Test
    void should_AskIdentityOnce_when_SameSessionIsVerifiedAgainSoon() {
        AtomicLong nanos = new AtomicLong();
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), nanos);

        assertThat(remembering.verify("valid-token")).isPresent();
        nanos.addAndGet(Duration.ofMillis(3_999).toNanos());
        assertThat(remembering.verify("valid-token")).hasValueSatisfying(user -> {
            assertThat(user.userId()).hasToString(USER_ID);
            assertThat(user.email()).isEqualTo("user@velode.io");
        });

        assertThat(verifications()).isOne();
    }

    /**
     * A user who keeps working never waits: near the end of the time a confirmation stands, the session is
     * confirmed again away from the request, and the answer that stood is given meanwhile.
     */
    @Test
    void should_ConfirmAgainWithoutWaiting_when_SessionIsStillInUseNearTheEndOfItsTime() {
        AtomicLong nanos = new AtomicLong();
        List<Runnable> renewals = new ArrayList<>();
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), nanos, renewals::add);
        assertThat(remembering.verify("valid-token")).isPresent();

        nanos.addAndGet(Duration.ofSeconds(4).toNanos());
        assertThat(remembering.verify("valid-token")).isPresent();
        assertThat(remembering.verify("valid-token")).isPresent();
        assertThat(verifications()).isOne();
        assertThat(renewals).hasSize(1);

        renewals.removeFirst().run();
        assertThat(verifications()).isEqualTo(2);
        // The renewal counts from when it was made: nine seconds after the first answer the session still stands.
        nanos.addAndGet(Duration.ofMillis(3_999).toNanos());
        assertThat(remembering.verify("valid-token")).isPresent();
        assertThat(verifications()).isEqualTo(2);
        assertThat(renewals).isEmpty();
    }

    /** A user who signs out elsewhere or loses access is refused as soon as the session is confirmed again. */
    @Test
    void should_RefuseUser_when_IdentityNoLongerConfirmsTheSession() {
        AtomicLong nanos = new AtomicLong();
        List<Runnable> renewals = new ArrayList<>();
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), nanos, renewals::add);
        assertThat(remembering.verify("valid-token")).isPresent();
        sessionEnded = true;

        nanos.addAndGet(Duration.ofSeconds(4).toNanos());
        assertThat(remembering.verify("valid-token")).isPresent();
        renewals.removeFirst().run();
        assertThat(remembering.verify("valid-token")).isEmpty();
        assertThat(verifications()).isEqualTo(2);

        // Without any request in between, the confirmation simply ends with its time.
        VelodeIdentity idle = remembering(Duration.ofSeconds(5), nanos, renewals::add);
        sessionEnded = false;
        assertThat(idle.verify("valid-token")).isPresent();
        sessionEnded = true;
        nanos.addAndGet(Duration.ofSeconds(5).toNanos());
        assertThat(idle.verify("valid-token")).isEmpty();
        assertThat(renewals).isEmpty();
    }

    /** A cookie Identity refuses costs one call, not one per request, and is asked about again when its time ends. */
    @Test
    void should_RememberARefusalForTheSameTime() {
        AtomicLong nanos = new AtomicLong();
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), nanos);

        assertThat(remembering.verify("expired-token")).isEmpty();
        assertThat(remembering.verify("expired-token")).isEmpty();
        assertThat(remembering.verify(" ")).isEmpty();
        assertThat(verifications()).isOne();

        nanos.addAndGet(Duration.ofSeconds(5).toNanos());
        assertThat(remembering.verify("expired-token")).isEmpty();
        assertThat(verifications()).isEqualTo(2);
    }

    /** Only what Identity said about the session is remembered, not that it could not be asked or was busy. */
    @Test
    void should_RememberNothing_when_IdentityDidNotAnswerAboutTheSession() {
        VelodeIdentity unconnected = new VelodeIdentity(
            properties(Duration.ofSeconds(5), 100), connections, new IdentityClient(properties().url()),
            new AtomicLong()::get, Runnable::run);
        assertThat(unconnected.verify("valid-token")).isEmpty();

        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), new AtomicLong());
        assertThat(remembering.verify("valid-token")).isPresent();
        assertThat(unconnected.verify("valid-token")).isPresent();

        identityBusy = true;
        assertThat(remembering.verify("valid-token-2")).isEmpty();
        identityBusy = false;
        assertThat(remembering.verify("valid-token-2")).isPresent();
    }

    @Test
    void should_AskIdentityEveryTime_when_NothingIsRemembered() {
        VelodeIdentity asking = remembering(Duration.ZERO, new AtomicLong());

        assertThat(asking.verify("valid-token")).isPresent();
        assertThat(asking.verify("valid-token")).isPresent();
        assertThat(asking.verify("expired-token")).isEmpty();
        assertThat(asking.verify("expired-token")).isEmpty();

        assertThat(verifications()).isEqualTo(4);
    }

    /** Requests that need the same answer at the same moment wait for one call to Identity. */
    @Test
    void should_AskIdentityOnce_when_ManyRequestsVerifyTheSameSessionAtOnce() throws Exception {
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), new AtomicLong());
        CountDownLatch asked = new CountDownLatch(1);
        CountDownLatch answer = new CountDownLatch(1);
        verificationArrived = asked;
        holdVerification = answer;

        try (ExecutorService requests = Executors.newFixedThreadPool(8)) {
            List<Future<Optional<VelodeIdentity.IdentityUser>>> verified = new ArrayList<>();
            for (int request = 0; request < 8; request++) {
                verified.add(requests.submit(() -> remembering.verify("valid-token")));
            }
            await(asked);
            // Give the other seven time to arrive while Identity has not answered the first.
            TimeUnit.MILLISECONDS.sleep(300);
            answer.countDown();
            for (Future<Optional<VelodeIdentity.IdentityUser>> one : verified) {
                assertThat(one.get(10, TimeUnit.SECONDS)).isPresent();
            }
        }

        assertThat(verifications()).isOne();
    }

    /** Signing in tells whose session it is, so the first page after it does not ask Identity again. */
    @Test
    void should_NotAskAgain_when_SessionWasJustIssuedBySignIn() {
        VelodeIdentity ownPage = remembering(Duration.ofSeconds(5), new AtomicLong());
        LoginStep started = ownPage.startLogin("user@velode.io", BROWSER, null);
        assertThat(ownPage.submitLoginCode(started.flow(), "12345678", BROWSER).failed()).isFalse();
        assertThat(verifications()).isOne();
        assertThat(ownPage.verify("valid-token")).isPresent();
        assertThat(verifications()).isOne();
    }

    @Test
    void should_AskIdentityAgain_when_ApplicationForgetsTheSession() {
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), new AtomicLong());
        assertThat(remembering.verify("valid-token")).isPresent();

        remembering.forget("another-token");
        remembering.forget(null);
        assertThat(remembering.verify("valid-token")).isPresent();
        assertThat(verifications()).isOne();

        remembering.forget("valid-token");
        sessionEnded = true;
        assertThat(remembering.verify("valid-token")).isEmpty();
        assertThat(verifications()).isEqualTo(2);
    }

    /** A sign-in is confirmed with Identity itself, whatever was remembered about its token. */
    @Test
    void should_AskIdentity_when_ConfirmingTheSessionOfASignIn() {
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), new AtomicLong());
        assertThat(remembering.verify("valid-token")).isPresent();
        sessionEnded = true;

        LoginStep started = remembering.startLogin("user@velode.io", BROWSER, null);
        LoginStep finished = remembering.submitLoginCode(started.flow(), "12345678", BROWSER);

        assertThat(finished.failed()).isTrue();
        assertThat(finished.error()).isEqualTo(LoginStep.LOGIN_FAILED);
    }

    /** A full memory keeps answering for the sessions it holds; the others are asked about every time. */
    @Test
    void should_KeepWhatItRemembers_when_MemoryIsFull() {
        AtomicLong nanos = new AtomicLong();
        connectOnce();
        VelodeIdentity small = new VelodeIdentity(
            properties(Duration.ofSeconds(5), 2), connections, new IdentityClient(properties().url()),
            nanos::get, Runnable::run);

        assertThat(small.verify("valid-token-1")).isPresent();
        assertThat(small.verify("valid-token-2")).isPresent();
        assertThat(small.verify("valid-token-3")).isPresent();
        assertThat(small.verify("valid-token-3")).isPresent();
        assertThat(small.verify("valid-token-1")).isPresent();
        assertThat(small.verify("valid-token-2")).isPresent();
        assertThat(verifications()).isEqualTo(4);

        // Once the first two have expired there is room again.
        nanos.addAndGet(Duration.ofSeconds(6).toNanos());
        assertThat(small.verify("valid-token-3")).isPresent();
        assertThat(small.verify("valid-token-3")).isPresent();
        assertThat(verifications()).isEqualTo(5);
    }

    /** An application connected to Identity that trusts what it said for the given time on the given clock. */
    private VelodeIdentity remembering(Duration kept, AtomicLong nanos) {
        return remembering(kept, nanos, Runnable::run);
    }

    private VelodeIdentity remembering(Duration kept, AtomicLong nanos, Executor renewals) {
        connectOnce();
        VelodeIdentityProperties properties = properties(kept, 100);
        return new VelodeIdentity(properties, connections, new IdentityClient(properties.url()), nanos::get, renewals);
    }

    private void connectOnce() {
        if (approvedKey == null) {
            connections.maintain();
            approve();
            connections.maintain();
        }
    }

    private VelodeIdentityProperties properties(Duration kept, int size) {
        return new VelodeIdentityProperties(properties().url(), properties().appUrl(), null, null, kept, size, INVITATION, null, null);
    }

    private synchronized long verifications() {
        return requests.stream().filter(body -> body.contains("\"token\":")).count();
    }

    /** An application at rest reads its stored connection once a minute, not every ten seconds. */
    @Test
    void should_ReadTheStoredConnectionOnceAMinute_when_ConnectionIsSettled() {
        connections.tick();
        approve();
        connections.tick();
        assertThat(velodeIdentity.isConnected()).isTrue();
        int loads = store.loads;

        for (int beat = 0; beat < 5; beat++) {
            connections.tick();
        }
        assertThat(store.loads).isEqualTo(loads);
        connections.tick();
        assertThat(store.loads).isGreaterThan(loads);

        // A key due for replacement is not left waiting.
        loads = store.loads;
        clock.advance(Duration.ofDays(31));
        connections.tick();
        assertThat(store.loads).isGreaterThan(loads);
    }

    private void approve() {
        approvedKey = pendingKeys.iterator().next();
        pendingKeys.clear();
    }

    private ConnectionManager manager() {
        return startedWith(INVITATION);
    }

    /** A replica of the application started with the given invitation, or with none. */
    private ConnectionManager startedWith(String invitation) {
        return new ConnectionManager(properties(invitation), "Lista \"beta\"", store,
            new IdentityClient(properties().url()), clock, new SecureRandom());
    }

    private VelodeIdentityProperties properties() {
        return properties(INVITATION);
    }

    private VelodeIdentityProperties properties(String invitation) {
        return new VelodeIdentityProperties(
            "http://localhost:" + identity.getAddress().getPort() + "/o/" + ORGANIZATION + "/", "https://lista.velode.io/", null, null, Duration.ZERO, null,
            invitation, null, null);
    }

    /** Identity says where the organization's calls go; that is not where the connector would guess. */
    private void tellAddresses(HttpExchange exchange) throws IOException {
        discoveries.incrementAndGet();
        respond(exchange, 200, toldAddresses != null ? toldAddresses
            : addresses(ORGANIZATION, host() + "/api/organizations/" + ORGANIZATION, null));
    }

    private synchronized void answer(HttpExchange exchange) throws IOException {
        if (outOfReach) {
            // The connection ends without an answer, as it does when nothing reaches Identity.
            exchange.close();
            return;
        }
        String path = exchange.getRequestURI().getPath().substring(("/api/organizations/" + ORGANIZATION).length());
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String key = exchange.getRequestHeaders().getFirst("X-Server-Connection-Key");
        requests.add(body);
        paths.add(path);
        if ("/verify".equals(path) && holdVerification != null) {
            verificationArrived.countDown();
            await(holdVerification);
        }
        // A key Identity has not seen is taken only with an invitation nobody has used; it does not say what was wrong.
        if ("/connection".equals(path) && !key.equals(approvedKey) && !pendingKeys.contains(key)
            && !invitations.remove(body.replaceAll(".*\"invitation\":\"([^\"]+)\".*", "$1"))) {
            respond(exchange, 403, "{\"status\":403,\"error\":\"CONNECTION_INVITATION_REQUIRED\","
                + "\"message\":\"A valid connection invitation is required\"}");
        } else if ("/connection".equals(path)) {
            String status = key.equals(approvedKey) ? "CONNECTED" : "PENDING";
            if ("PENDING".equals(status)) {
                pendingKeys.add(key);
            }
            assertThat(body).contains("\"key\":\"" + key + "\"");
            respond(exchange, 200, "{\"success\":true,\"data\":{\"status\":\"" + status + "\",\"code\":\"4F7-A92\""
                + ("CONNECTED".equals(status) ? ",\"appSlug\":\"lista\"" : ",\"appSlug\":null") + "}}");
        } else if (!key.equals(approvedKey)) {
            respond(exchange, 401, "{\"status\":401,\"error\":\"INVALID_CONNECTION_KEY\",\"message\":\"Invalid server connection key\"}");
        } else if (identityBusy) {
            respond(exchange, 503, "{\"status\":503,\"error\":\"VERIFICATION_BUSY\",\"message\":\"Try again\"}");
        } else if (path.startsWith("/login-flow/")) {
            loginFlow(exchange, path.substring("/login-flow/".length()), body);
        } else if (path.startsWith("/account/")) {
            account(exchange, path.substring("/account/".length()), body);
        } else if (body.contains("incomplete-")) {
            respond(exchange, 200,
                "{\"success\":true,\"data\":{\"userId\":\"not-a-uuid\",\"sessionToken\":\"valid-token\"}}");
        } else if (body.contains("oversized-")) {
            respond(exchange, 200, "{\"success\":true,\"data\":{\"userId\":\"" + USER_ID + "\",\"email\":\""
                + "a".repeat(70_000) + "@velode.io\"}}");
        } else if ("/session/revoke".equals(path)) {
            // Identity ends the session; one that still passes the browser by its own sign-out says where.
            boolean ended = body.contains("valid-token") && !sessionEnded;
            sessionEnded = sessionEnded || ended;
            if (ended && signOutUrl != null) {
                respond(exchange, 200, "{\"success\":true,\"data\":{\"signOutUrl\":\"" + signOutUrl + "\"}}");
            } else {
                respond(exchange, 204, "");
            }
        } else if ("/connection/rotate".equals(path)) {
            approvedKey = body.replaceAll(".*\"newKey\":\"([^\"]+)\".*", "$1");
            respond(exchange, 204, "");
        } else if (body.contains("\"appSlug\":\"lista\"") && (body.contains("valid-token") || body.contains("valid-code"))
            && !(sessionEnded && "/verify".equals(path))) {
            respond(exchange, 200, "{\"success\":true,\"data\":{\"userId\":\"" + USER_ID + "\",\"email\":\"user@velode.io\","
                + "\"appSlug\":\"lista\",\"sessionToken\":\"valid-token\",\"expiresAt\":\"" + NOW.plus(Duration.ofDays(1)) + "\"}}");
        } else {
            respond(exchange, 401, "{\"status\":401,\"error\":\"UNAUTHORIZED\",\"message\":\"Invalid or expired token\"}");
        }
    }

    /**
     * Identity answers for the user of {@code valid-token} only; a setup is confirmed with its own id and key, the
     * mailed code 87654321 and the authenticator code 123456, which also turns the authenticator off.
     */
    private void account(HttpExchange exchange, String step, String body) throws IOException {
        if (!body.contains("\"token\":\"valid-token\"")) {
            respond(exchange, 401, "{\"status\":401,\"error\":\"INVALID_SESSION\",\"message\":\"The session is not valid\"}");
            return;
        }
        switch (step) {
            case "second-factor" -> respond(exchange, 200,
                "{\"success\":true,\"data\":{\"authenticator\":false,\"securityKeys\":true}}");
            case "authenticator/setup" -> respond(exchange, 200, "{\"success\":true,\"data\":{\"setupId\":\"" + SETUP_ID
                + "\",\"manualKey\":\"" + MANUAL_KEY + "\",\"otpauthUri\":\"otpauth://totp/Velode\","
                + "\"qrDataUri\":\"data:image/png;base64,AA==\",\"expiresAt\":\"" + NOW.plus(Duration.ofMinutes(10)) + "\"}}");
            case "authenticator/resend" -> respond(exchange, 200,
                "{\"success\":true,\"data\":{\"authenticator\":false,\"securityKeys\":true}}");
            case "authenticator/confirm" -> {
                if (body.contains("\"setupId\":\"" + SETUP_ID + "\",\"manualKey\":\"" + MANUAL_KEY + "\"")
                    && body.contains("\"emailCode\":\"87654321\"") && body.contains("\"code\":\"123456\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"authenticator\":true,\"securityKeys\":true}}");
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"INVALID_EMAIL_CODE\",\"message\":\"Not valid\"}");
                }
            }
            case "authenticator/disable" -> {
                if (body.contains("\"code\":\"123456\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"authenticator\":false,\"securityKeys\":true}}");
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"INVALID_CODE\",\"message\":\"The code is not valid\"}");
                }
            }
            default -> respond(exchange, 404, "");
        }
    }

    /**
     * Identity decides each step; 22222222 belongs to an account with TOTP, 33333333 yields a token it disowns,
     * 44444444 a session without an expiry, and broken@velode.io a flow without a usable identifier. 55555555 and
     * the provider's {@code hosted-code} get the answer of an Identity that finishes the sign-in on its own page,
     * and the authenticator code 654321 is taken only with a solved Turnstile token. 66666666 and the provider's
     * {@code second-factor-code} get the answer a test chose, and a passkey sign-in starts only when Identity's
     * options offer passkeys.
     */
    private void loginFlow(HttpExchange exchange, String step, String body) throws IOException {
        boolean ownFlow = body.contains("\"flowId\":\"" + FLOW_ID + "\",\"flowSecret\":\"" + FLOW_SECRET + "\"");
        String issued = body.contains("\"code\":\"33333333\"") ? "forged-token" : "valid-token";
        if ((!providerSignIn && step.startsWith("oauth-"))
            || (!keySteps && (step.startsWith("security-key") || step.startsWith("passkey")))) {
            respond(exchange, 404, "{\"status\":404,\"error\":\"Not Found\",\"path\":\"/login-flow/" + step + "\"}");
            return;
        }
        switch (step) {
            case "options" -> respond(exchange, 200,
                "{\"success\":true,\"data\":{\"turnstileSiteKey\":\"site-key\""
                    + (startTurnstile ? ",\"turnstileAction\":\"identity_start\"" : "")
                    + (secondFactorTurnstileAction != null
                        ? ",\"secondFactorTurnstileAction\":\"" + secondFactorTurnstileAction + "\"" : "")
                    + (providerSignIn ? ",\"providers\":[\"google\",\"Not A Provider\",7]" : "")
                    + (passkeys != null ? ",\"passkeys\":" + passkeys : "") + "}}");
            case "oauth-start" -> oauthStart(exchange, body);
            case "oauth-callback" -> {
                if (!ownFlow || !body.contains("\"state\":\"" + OAUTH_STATE + "\"")) {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"NO_FLOW\",\"message\":\"No sign-in to continue\"}");
                } else if (body.contains("\"error\":")) {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"OAUTH_CANCELLED\",\"message\":\"Cancelled\"}");
                } else if (body.contains("\"code\":\"totp-code\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"TOTP\"}}");
                } else if (body.contains("\"code\":\"second-factor-code\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":" + secondFactorAnswer + "}");
                } else if (body.contains("\"code\":\"hosted-code\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"HOSTED_LOGIN\"}}");
                } else if (body.contains("\"code\":\"done-code\"")) {
                    respondDone(exchange, "valid-token");
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"OAUTH_FAILED\",\"message\":\"Not completed\"}");
                }
            }
            case "start" -> respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"EMAIL_CODE\",\"flowId\":\""
                + (body.contains("broken@") ? "not-a-uuid" : FLOW_ID) + "\",\"flowSecret\":\"" + FLOW_SECRET + "\"}}");
            case "resend" -> {
                if (ownFlow) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"EMAIL_CODE\"}}");
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"NO_FLOW\",\"message\":\"No sign-in to continue\"}");
                }
            }
            case "email-code" -> {
                if (ownFlow && body.contains("\"code\":\"22222222\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"TOTP\"}}");
                } else if (ownFlow && body.contains("\"code\":\"66666666\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":" + secondFactorAnswer + "}");
                } else if (ownFlow && body.contains("\"code\":\"55555555\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"HOSTED_LOGIN\"}}");
                } else if (ownFlow && body.contains("\"code\":\"44444444\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"DONE\",\"userId\":\"" + USER_ID
                        + "\",\"sessionToken\":\"valid-token\"}}");
                } else if (ownFlow && (body.contains("\"code\":\"12345678\"") || body.contains("\"code\":\"33333333\""))) {
                    respondDone(exchange, issued);
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"INVALID_CODE\",\"message\":\"The code is not valid\"}");
                }
            }
            case "totp" -> {
                if (ownFlow && body.contains("\"code\":\"654321\"")
                    && !body.contains("\"turnstileToken\":\"solved-token\"")) {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"TURNSTILE_REJECTED\",\"message\":\"Solve it\"}");
                } else if (ownFlow && (body.contains("\"code\":\"123456\"") || body.contains("\"code\":\"654321\""))) {
                    respondDone(exchange, issued);
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"INVALID_CODE\",\"message\":\"The code is not valid\"}");
                }
            }
            case "security-key-options" -> {
                if (ownFlow) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"SECURITY_KEY\",\"options\":"
                        + quoted(keyOptions) + "}}");
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"NO_FLOW\",\"message\":\"No sign-in to continue\"}");
                }
            }
            case "security-key" -> signed(exchange, ownFlow, body, true);
            case "passkey-options" -> {
                if (passkeyStartAnswer != null) {
                    respond(exchange, 200, "{\"success\":true,\"data\":" + passkeyStartAnswer + "}");
                } else if ("true".equals(passkeys)) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"PASSKEY\",\"flowId\":\"" + FLOW_ID
                        + "\",\"flowSecret\":\"" + FLOW_SECRET + "\",\"options\":" + quoted(keyOptions) + "}}");
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"PASSKEYS_UNAVAILABLE\",\"message\":\"Not offered\"}");
                }
            }
            case "passkey" -> signed(exchange, ownFlow, body, false);
            default -> respond(exchange, 404, "");
        }
    }

    /**
     * Identity takes what the key of the tests signed, for the flow in progress. The disowned credential gets a
     * session token Identity then disowns, and the guarded one, as a second factor, is taken only with a solved
     * Turnstile token; any other is not accepted.
     */
    private void signed(HttpExchange exchange, boolean ownFlow, String body, boolean secondFactor) throws IOException {
        Object credential = sent(body).get("credential");
        boolean guarded = secondFactor && GUARDED_CREDENTIAL.equals(credential);
        if (!ownFlow) {
            respond(exchange, 400, "{\"status\":400,\"error\":\"NO_FLOW\",\"message\":\"No sign-in to continue\"}");
        } else if (guarded && !body.contains("\"turnstileToken\":\"solved-token\"")) {
            respond(exchange, 400, "{\"status\":400,\"error\":\"TURNSTILE_REJECTED\",\"message\":\"Solve it\"}");
        } else if (guarded || CREDENTIAL.equals(credential)) {
            respondDone(exchange, "valid-token");
        } else if (DISOWNED_CREDENTIAL.equals(credential)) {
            respondDone(exchange, "forged-token");
        } else {
            respond(exchange, 400, "{\"status\":400,\"error\":\"INVALID_CREDENTIAL\",\"message\":\"Not accepted\"}");
        }
    }

    /**
     * The fields of a JSON object the connector sent or answered, read by a parser that takes nothing but JSON: no
     * control character as it is, no loose quote and nothing after the object.
     */
    private static Map<String, Object> sent(String body) {
        try {
            return (JSONObject) new JSONParser(JSONParser.MODE_RFC4627).parse(body);
        } catch (ParseException | ClassCastException exception) {
            throw new AssertionError("Not a JSON object: " + body, exception);
        }
    }

    /** A text as a JSON string, the way Identity and a page's {@code JSON.stringify} write it. */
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
     * Identity starts a sign-in with Google only for the application's own callback, refuses a provider the
     * organization has not set up, and names a plain HTTP address for {@code plain}, as something broken would.
     */
    private void oauthStart(HttpExchange exchange, String body) throws IOException {
        if (!body.contains("\"redirectUri\":\"https://lista.velode.io/velode-identity/oauth/callback\"")) {
            respond(exchange, 400, "{\"status\":400,\"error\":\"INVALID_REDIRECT_URI\",\"message\":\"Not allowed\"}");
        } else if (body.contains("\"provider\":\"google\"") || body.contains("\"provider\":\"plain\"")) {
            String scheme = body.contains("\"provider\":\"plain\"") ? "http" : "https";
            respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"OAUTH_REDIRECT\",\"flowId\":\"" + FLOW_ID
                + "\",\"flowSecret\":\"" + FLOW_SECRET + "\",\"authorizationUrl\":\"" + scheme
                + "://accounts.google.com/o/oauth2/v2/auth?state=" + OAUTH_STATE + "\"}}");
        } else {
            respond(exchange, 400, "{\"status\":400,\"error\":\"PROVIDER_UNAVAILABLE\",\"message\":\"Not available\"}");
        }
    }

    private void respondDone(HttpExchange exchange, String token) throws IOException {
        respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"DONE\",\"userId\":\"" + USER_ID
            + "\",\"email\":\"user@velode.io\",\"appSlug\":\"lista\",\"sessionToken\":\"" + token
            + "\",\"expiresAt\":\"" + NOW.plus(Duration.ofDays(1)) + "\"}}");
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Timed out coordinating replicas");
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted coordinating replicas", exception);
        }
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private static final class MemoryStore implements ConnectionStore {

        private String value;
        private volatile int loads;
        private volatile BiConsumer<Connection, Connection> beforeCompareAndSet = (expected, updated) -> { };

        @Override
        public synchronized Optional<String> load() {
            loads++;
            return Optional.ofNullable(value);
        }

        @Override
        public synchronized boolean create(String created) {
            if (value != null) {
                return false;
            }
            value = created;
            return true;
        }

        @Override
        public boolean compareAndSet(String expected, String updated) {
            beforeCompareAndSet.accept(Connection.decode(expected), Connection.decode(updated));
            synchronized (this) {
                if (!Objects.equals(value, expected)) {
                    return false;
                }
                value = updated;
                return true;
            }
        }
    }

    private static final class MutableClock extends Clock {

        private Instant now;

        private MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }
}
