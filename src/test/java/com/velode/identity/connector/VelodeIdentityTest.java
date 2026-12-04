package com.velode.identity.connector;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.velode.identity.connector.ConnectionManager.Connection;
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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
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
    private static final String BROWSER = "198.51.100.7";
    private static final String INVITATION = "I".repeat(43);
    private static final UUID SETUP_ID = UUID.fromString("0b6f1e2d-3c4a-4b5c-8d9e-0f1a2b3c4d5e");
    private static final String MANUAL_KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    private static final String SECOND_INVITATION = "J".repeat(43);
    private static final String OAUTH_STATE = "S".repeat(43);

    private final Set<String> invitations = new HashSet<>(Set.of(INVITATION));
    private final Set<String> pendingKeys = new HashSet<>();
    private final List<String> requests = new ArrayList<>();
    private final MemoryStore store = new MemoryStore();
    private final java.util.concurrent.atomic.AtomicInteger discoveries = new java.util.concurrent.atomic.AtomicInteger();
    private volatile String toldAddresses;
    private volatile String signOutUrl;
    private volatile String approvedKey;
    private volatile boolean sessionEnded;
    private volatile boolean identityBusy;
    /** Whether Identity has the login-flow steps of a provider sign-in, as one before them does not. */
    private volatile boolean providerSignIn;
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
        client.loginUrl();
        client.loginUrl();
        client.post("/verify", "key", java.util.Map.of("token", "valid-token"));
        assertThat(discoveries.get() - before).isEqualTo(1);

        toldAddresses = "{\"success\":true,\"data\":{\"organizationId\":\"" + ORGANIZATION
            + "\",\"loginUrl\":\"http://localhost:" + identity.getAddress().getPort() + "/sign-in\","
            + "\"apiUrl\":\"https://elsewhere.example/api/organizations/" + ORGANIZATION + "\"}}";
        IdentityClient misled = new IdentityClient(properties().url());

        assertThatThrownBy(misled::loginUrl).isInstanceOf(IdentityUnavailableException.class);
        assertThatThrownBy(() -> misled.post("/verify", "key", java.util.Map.of("token", "valid-token")))
            .isInstanceOf(IdentityUnavailableException.class);
    }

    /** An account whose only second factor is a security key finishes on Identity's own page. */
    @Test
    void should_SendTheUserToIdentitysPage_when_TheAccountFinishesSigningInThere() {
        connections.maintain();
        approve();
        connections.maintain();
        VelodeIdentity.LoginFlow flow = velodeIdentity.startLogin("user@velode.io", BROWSER, null).flow();

        VelodeIdentity.LoginStep step = velodeIdentity.submitLoginCode(flow, "55555555", BROWSER);

        assertThat(step.failed()).isFalse();
        assertThat(step.next()).isEqualTo(VelodeIdentity.LoginStep.Next.HOSTED_LOGIN);
        assertThat(step.session()).isNull();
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

        VelodeIdentity.AuthenticatorSetup setup = velodeIdentity.startAuthenticatorSetup(signedIn, BROWSER).setup();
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

    /** A sign-out ends the session at Identity at once; where the browser goes next is believed only on Identity's host. */
    @Test
    void should_EndTheSessionAtIdentityAndSayWhereTheBrowserGoes_when_UserSignsOut() {
        connections.maintain();
        approve();
        connections.maintain();
        signOutUrl = "http://localhost:" + identity.getAddress().getPort() + "/o/" + ORGANIZATION + "/logout/return?ticket=t";
        assertThat(velodeIdentity.verify("valid-token")).isPresent();

        assertThat(velodeIdentity.signOut("valid-token")).contains(signOutUrl);
        assertThat(velodeIdentity.verify("valid-token")).isEmpty();
        // Nothing left to end: the browser stays in the application.
        assertThat(velodeIdentity.signOut("valid-token")).isEmpty();

        sessionEnded = false;
        signOutUrl = "https://elsewhere.example/logout/return?ticket=t";
        assertThat(velodeIdentity.signOut("valid-token")).isEmpty();
    }

    @Test
    void should_AuthenticateUsersOnlyAfterAdministratorApproves() {
        connections.maintain();

        assertThat(velodeIdentity.isConnected()).isFalse();
        assertThat(velodeIdentity.loginUrl("state")).isEmpty();
        assertThat(velodeIdentity.verify("valid-token")).isEmpty();
        assertThat(pendingKeys).hasSize(1);
        assertThat(requests.getFirst()).contains("\"origin\":\"https://lista.velode.io\"",
            "\"name\":\"Lista \\\"beta\\\"\"", "\"invitation\":\"" + INVITATION + "\"",
            "\"callbackPath\":\"/velode-identity/callback\"");

        // The invitation is used by now; Identity knows the key and no longer looks at it.
        approve();
        connections.maintain();

        assertThat(velodeIdentity.loginUrl("a b")).contains(
            "http://localhost:" + identity.getAddress().getPort() + "/sign-in?appSlug=lista"
                + "&returnTo=https%3A%2F%2Flista.velode.io%2Fvelode-identity%2Fcallback&state=a+b");
        assertThat(velodeIdentity.verify("valid-token")).hasValueSatisfying(user -> {
            assertThat(user.userId()).hasToString(USER_ID);
            assertThat(user.email()).isEqualTo("user@velode.io");
        });
        assertThat(velodeIdentity.exchange("valid-code")).hasValueSatisfying(session -> {
            assertThat(session.token()).isEqualTo("valid-token");
            assertThat(session.expiresAt()).isEqualTo(NOW.plus(Duration.ofDays(1)));
            assertThat(session).hasToString("IdentitySession[user=" + session.user() + "]");
        });
        assertThat(velodeIdentity.verify("expired-token")).isEmpty();
        assertThat(velodeIdentity.isConnected()).isTrue();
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
        assertThat(velodeIdentity.loginUrl("state")).isEmpty();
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

        assertThat(velodeIdentity.loginOptions()).contains(new LoginOptions("site-key", "identity_start"));
        LoginStep started = velodeIdentity.startLogin("user@velode.io", BROWSER, "solved-token");
        assertThat(started.next()).isEqualTo(LoginStep.Next.EMAIL_CODE);
        assertThat(started.flow()).isEqualTo(new LoginFlow(UUID.fromString(FLOW_ID), FLOW_SECRET));
        assertThat(started.flow()).hasToString("LoginFlow[id=" + FLOW_ID + "]");
        assertThat(requests.getLast()).contains(
            "\"appSlug\":\"lista\"", "\"email\":\"user@velode.io\"", "\"clientAddress\":\"" + BROWSER + "\"",
            "\"turnstileToken\":\"solved-token\"");

        assertThat(velodeIdentity.submitLoginCode(started.flow(), "00000000", BROWSER).error()).isEqualTo("INVALID_CODE");
        LoginStep totp = velodeIdentity.submitLoginCode(started.flow(), "22222222", BROWSER);
        assertThat(totp.next()).isEqualTo(LoginStep.Next.TOTP);
        assertThat(totp.flow()).isEqualTo(started.flow());
        LoginStep done = velodeIdentity.submitAuthenticatorCode(totp.flow(), "123456", BROWSER);
        assertThat(done.next()).isEqualTo(LoginStep.Next.DONE);
        assertThat(done.session().token()).isEqualTo("valid-token");
        assertThat(done.session().user().userId()).hasToString(USER_ID);
        assertThat(requests.getLast()).contains("\"token\":\"valid-token\"");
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
            .isEqualTo("{\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"providers\":[]}");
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
        assertThat(signedOut.getRedirectedUrl()).isEqualTo("/");
        assertThat(signedOut.getCookie(VelodeIdentity.SESSION_COOKIE).getMaxAge()).isZero();
        assertThat(signedOut.getHeader("Cache-Control")).isEqualTo("no-store");
    }

    @Test
    void should_ReturnHome_when_StateCookieCarriesAnUnreadableReturnAddress() throws Exception {
        connect();
        MockHttpServletRequest callback = new MockHttpServletRequest("GET", VelodeIdentity.CALLBACK_PATH);
        callback.setCookies(new Cookie("velode_identity_state", "state.%%%"));
        callback.setParameter("velode_identity_state", "state");
        callback.setParameter("velode_identity_code", "valid-code");

        MockHttpServletResponse response = send(filter(), callback);

        assertThat(response.getRedirectedUrl()).isEqualTo("/");
        assertThat(response.getCookie(VelodeIdentity.SESSION_COOKIE).getValue()).isEqualTo("valid-token");
        assertThat(response.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(response.getHeader("Cache-Control")).isEqualTo("no-store");
    }

    @Test
    void should_RefuseSession_when_IdentityAnswersWithoutAUsableUserTokenOrExpiry() {
        connect();

        assertThat(velodeIdentity.exchange("incomplete-code")).isEmpty();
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
            "\"clientAddress\":\"" + BROWSER + "\"", "\"turnstileToken\":\"solved-token\"");

        LoginStep done = velodeIdentity.completeOAuthLogin(
            started.flow(), OAUTH_STATE, "done-code", null, "https://accounts.google.com", BROWSER);
        assertThat(done.next()).isEqualTo(LoginStep.Next.DONE);
        assertThat(done.session().token()).isEqualTo("valid-token");
        assertThat(requests.get(requests.size() - 2)).contains("\"state\":\"" + OAUTH_STATE + "\"",
            "\"code\":\"done-code\"", "\"iss\":\"https://accounts.google.com\"", "\"clientAddress\":\"" + BROWSER + "\"")
            .doesNotContain("\"error\"");
        assertThat(requests.getLast()).contains("\"token\":\"valid-token\"");

        LoginStep totp = velodeIdentity.completeOAuthLogin(started.flow(), OAUTH_STATE, "totp-code", null, null, BROWSER);
        assertThat(totp.next()).isEqualTo(LoginStep.Next.TOTP);
        assertThat(totp.flow()).isEqualTo(started.flow());
        assertThat(velodeIdentity.submitAuthenticatorCode(totp.flow(), "123456", BROWSER).next())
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
            .isEqualTo("{\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\",\"providers\":[\"google\"]}");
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
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/velode-identity/flow/" + step);
        request.setRemoteAddr(BROWSER);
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
        return new VelodeIdentityFilter(velodeIdentity, properties().appOrigin(), "/login", new SecureRandom());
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
        VelodeIdentity remembering = remembering(Duration.ofSeconds(5), new AtomicLong());

        assertThat(remembering.exchange("valid-code")).isPresent();
        assertThat(remembering.verify("valid-token")).isPresent();
        assertThat(verifications()).isZero();

        VelodeIdentity ownPage = remembering(Duration.ofSeconds(5), new AtomicLong());
        LoginStep started = ownPage.startLogin("user@velode.io", "203.0.113.9", null);
        assertThat(ownPage.submitLoginCode(started.flow(), "12345678", "203.0.113.9").failed()).isFalse();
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

        LoginStep started = remembering.startLogin("user@velode.io", "203.0.113.9", null);
        LoginStep finished = remembering.submitLoginCode(started.flow(), "12345678", "203.0.113.9");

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
        return new VelodeIdentityProperties(properties().url(), properties().appUrl(), null, null, kept, size, INVITATION, null);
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
            invitation, null);
    }

    /** Identity says where the organization is reached; its sign-in page is not where the connector would guess. */
    private void tellAddresses(HttpExchange exchange) throws IOException {
        discoveries.incrementAndGet();
        String host = "http://localhost:" + identity.getAddress().getPort();
        respond(exchange, 200, toldAddresses != null ? toldAddresses
            : "{\"success\":true,\"data\":{\"organizationId\":\"" + ORGANIZATION + "\",\"loginUrl\":\"" + host
                + "/sign-in\",\"apiUrl\":\"" + host + "/api/organizations/" + ORGANIZATION + "\"}}");
    }

    private synchronized void answer(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath().substring(("/api/organizations/" + ORGANIZATION).length());
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String key = exchange.getRequestHeaders().getFirst("X-Server-Connection-Key");
        requests.add(body);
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
            // Identity ends the session and, when the browser is signed in to it, says where to end that too.
            if (body.contains("valid-token") && !sessionEnded) {
                sessionEnded = true;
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
     * mailed code 87654321 and the authenticator code 123456.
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
            case "authenticator/confirm" -> {
                if (body.contains("\"setupId\":\"" + SETUP_ID + "\",\"manualKey\":\"" + MANUAL_KEY + "\"")
                    && body.contains("\"emailCode\":\"87654321\"") && body.contains("\"code\":\"123456\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"authenticator\":true,\"securityKeys\":true}}");
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"INVALID_EMAIL_CODE\",\"message\":\"Not valid\"}");
                }
            }
            default -> respond(exchange, 404, "");
        }
    }

    /**
     * Identity decides each step; 22222222 belongs to an account with TOTP, 33333333 yields a token it disowns,
     * 44444444 a session without an expiry, and broken@velode.io a flow without a usable identifier.
     */
    private void loginFlow(HttpExchange exchange, String step, String body) throws IOException {
        boolean ownFlow = body.contains("\"flowId\":\"" + FLOW_ID + "\",\"flowSecret\":\"" + FLOW_SECRET + "\"");
        String issued = body.contains("\"code\":\"33333333\"") ? "forged-token" : "valid-token";
        if (!providerSignIn && step.startsWith("oauth-")) {
            respond(exchange, 404, "{\"status\":404,\"error\":\"Not Found\",\"path\":\"/login-flow/" + step + "\"}");
            return;
        }
        switch (step) {
            case "options" -> respond(exchange, 200,
                "{\"success\":true,\"data\":{\"turnstileSiteKey\":\"site-key\",\"turnstileAction\":\"identity_start\""
                    + (providerSignIn ? ",\"providers\":[\"google\",\"Not A Provider\",7]" : "") + "}}");
            case "oauth-start" -> oauthStart(exchange, body);
            case "oauth-callback" -> {
                if (!ownFlow || !body.contains("\"state\":\"" + OAUTH_STATE + "\"")) {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"NO_FLOW\",\"message\":\"No sign-in to continue\"}");
                } else if (body.contains("\"error\":")) {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"OAUTH_CANCELLED\",\"message\":\"Cancelled\"}");
                } else if (body.contains("\"code\":\"totp-code\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"TOTP\"}}");
                } else if (body.contains("\"code\":\"done-code\"")) {
                    respondDone(exchange, "valid-token");
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"OAUTH_FAILED\",\"message\":\"Not completed\"}");
                }
            }
            case "start" -> respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"EMAIL_CODE\",\"flowId\":\""
                + (body.contains("broken@") ? "not-a-uuid" : FLOW_ID) + "\",\"flowSecret\":\"" + FLOW_SECRET + "\"}}");
            case "email-code" -> {
                if (ownFlow && body.contains("\"code\":\"22222222\"")) {
                    respond(exchange, 200, "{\"success\":true,\"data\":{\"next\":\"TOTP\"}}");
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
                if (ownFlow && body.contains("\"code\":\"123456\"")) {
                    respondDone(exchange, issued);
                } else {
                    respond(exchange, 400, "{\"status\":400,\"error\":\"INVALID_CODE\",\"message\":\"The code is not valid\"}");
                }
            }
            default -> respond(exchange, 404, "");
        }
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
