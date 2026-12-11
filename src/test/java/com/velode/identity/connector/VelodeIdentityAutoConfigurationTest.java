package com.velode.identity.connector;

import com.velode.identity.connector.ConnectionManager.Connection;
import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The stored connection is named after the organization and the application, so it is found again when Identity is
 * reached at another address, and the name an earlier connector gave it is still known. The application's settings
 * reach what the connector configures for it.
 */
class VelodeIdentityAutoConfigurationTest {

    private static final String ORGANIZATION = "891602e0-f43a-41de-a768-281aeaf8b913";
    private static final String ANOTHER_ORGANIZATION = "0b6f1e2d-3c4a-4b5c-8d9e-0f1a2b3c4d5e";
    private static final String IDENTITY = "https://iam.velode.io";
    private static final String APP_URL = "https://lista.velode.io";
    private static final String SSO_COOKIE = "__Secure-velode_identity_sso";

    @Test
    void should_NameTheStoredConnectionTheSame_when_IdentityIsReachedAtAnotherAddress() {
        String id = storeId(IDENTITY + "/o/" + ORGANIZATION, APP_URL);

        assertThat(storeId("https://identity.internal:8443/o/" + ORGANIZATION, APP_URL)).isEqualTo(id);
        assertThat(storeId("http://localhost:8080/o/" + ORGANIZATION, APP_URL)).isEqualTo(id);
        assertThat(storeId(IDENTITY + "/o/" + ORGANIZATION + "/", APP_URL + "/")).isEqualTo(id);
    }

    @Test
    void should_NameTheStoredConnectionTheSame_when_TheAddressSpellsTheOrganizationInAnotherCase() {
        String id = storeId(IDENTITY + "/o/" + ORGANIZATION, APP_URL);

        assertThat(storeId(IDENTITY + "/o/" + ORGANIZATION.toUpperCase(Locale.ROOT), APP_URL)).isEqualTo(id);
        assertThat(storeId("https://identity.internal/o/891602E0-f43a-41DE-a768-281aeaf8B913", APP_URL)).isEqualTo(id);
    }

    /** Applications and organizations that share one database each keep their own connection. */
    @Test
    void should_NameTheStoredConnectionApart_when_TheOrganizationOrTheApplicationIsAnother() {
        String id = storeId(IDENTITY + "/o/" + ORGANIZATION, APP_URL);

        assertThat(storeId(IDENTITY + "/o/" + ANOTHER_ORGANIZATION, APP_URL)).isNotEqualTo(id);
        assertThat(storeId(IDENTITY + "/o/" + ORGANIZATION, "https://agenda.velode.io")).isNotEqualTo(id);
        assertThat(storeId(IDENTITY + "/o/" + ORGANIZATION, APP_URL + ":8443")).isNotEqualTo(id);
        assertThat(storeId(IDENTITY + "/o/" + ANOTHER_ORGANIZATION, "https://agenda.velode.io")).isNotEqualTo(id);
    }

    /**
     * The name is what finds the connection again after an upgrade, so it is pinned: the first 16 bytes, in hex, of
     * the SHA-256 of {@code v2}, the organization and the application's address, each on its own line.
     */
    @Test
    void should_KeepTheNameOfTheStoredConnectionAcrossVersions() {
        assertThat(storeId(IDENTITY + "/o/" + ORGANIZATION, APP_URL)).isEqualTo("1f68bfbcc24089b6e9fbb469550fddd2");
        // What a connector before 0.10 named it: the same digest of Identity's address and the application's.
        assertThat(formerStoreId(IDENTITY + "/o/" + ORGANIZATION, APP_URL)).isEqualTo("c196d75f6d18da1c5b799ea51c59c3e6");
        assertThat(formerStoreId(IDENTITY + "/o/" + ORGANIZATION + "/", APP_URL + "/"))
            .isEqualTo("c196d75f6d18da1c5b799ea51c59c3e6");
    }

    /** An earlier connector named the connection after Identity's address, which is why it did not survive a new one. */
    @Test
    void should_NameTheFormerStoredConnectionAfterIdentitysAddress() {
        String former = formerStoreId(IDENTITY + "/o/" + ORGANIZATION, APP_URL);

        assertThat(former).matches("[0-9a-f]{32}").isNotEqualTo(storeId(IDENTITY + "/o/" + ORGANIZATION, APP_URL));
        assertThat(formerStoreId("https://identity.internal:8443/o/" + ORGANIZATION, APP_URL)).isNotEqualTo(former);
        assertThat(formerStoreId("http://localhost:8080/o/" + ORGANIZATION, APP_URL)).isNotEqualTo(former);
        assertThat(formerStoreId(IDENTITY + "/o/" + ANOTHER_ORGANIZATION, APP_URL)).isNotEqualTo(former);
        assertThat(formerStoreId(IDENTITY + "/o/" + ORGANIZATION, "https://agenda.velode.io")).isNotEqualTo(former);
    }

    /**
     * An application upgraded from an earlier connector starts with the address it already uses and finds its
     * connection: the store in its database copies the row named after that address to the row named after the
     * organization, and not the other way round.
     */
    @Test
    void should_FindTheConnectionOfAnEarlierConnector_when_TheApplicationKeepsItInItsDatabase() {
        String url = "http://localhost:1/o/" + ORGANIZATION;
        // Approved and not due for a new key, so the application has nothing to ask Identity while it starts.
        String connection = new Connection("K".repeat(43), null, "lista", Instant.now()).encode();
        ConnectionStoreTest.Table table = new ConnectionStoreTest.Table();
        table.rows.put(formerStoreId(url, APP_URL), connection);

        new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(VelodeIdentityAutoConfiguration.class))
            .withBean(JdbcTemplate.class, () -> table)
            .withPropertyValues("velode.identity.url=" + url, "velode.identity.app-url=" + APP_URL)
            .run(context -> {
                assertThat(context).hasNotFailed();
                assertThat(context.getBean(ConnectionStore.class)).isInstanceOf(ConnectionStore.Jdbc.class);
                assertThat(context.getBean(ConnectionStore.class).load()).contains(connection);
            });

        assertThat(table.rows).containsOnly(
            Map.entry(formerStoreId(url, APP_URL), connection), Map.entry(storeId(url, APP_URL), connection));
        assertThat(table.copies).isOne();
    }

    /** The application sets where a sign-out leaves the browser, and the connector's sign-out address goes there. */
    @Test
    void should_LeaveSignedOutUsersAtTheConfiguredPage() {
        new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(VelodeIdentityAutoConfiguration.class))
            .withBean(ConnectionStore.class, UnusedStore::new)
            .withPropertyValues(
                "velode.identity.url=http://localhost:1/o/" + ORGANIZATION,
                "velode.identity.app-url=" + APP_URL,
                "velode.identity.signed-out-page=/signed-out")
            .run(context -> {
                assertThat(context).hasNotFailed();
                assertThat(context.getBean(VelodeIdentityProperties.class).signedOutPage()).isEqualTo("/signed-out");
                MockHttpServletRequest signOut = new MockHttpServletRequest("POST", "/velode-identity/logout");
                signOut.addHeader("Origin", APP_URL);
                MockHttpServletResponse signedOut = new MockHttpServletResponse();

                context.getBean(VelodeIdentityFilter.class).doFilter(signOut, signedOut, new MockFilterChain());

                assertThat(signedOut.getStatus()).isEqualTo(303);
                assertThat(signedOut.getHeader("Location")).isEqualTo("/signed-out");
            });
    }

    @Test
    void should_LeaveSignedOutUsersAtHome_when_NoPageIsConfigured() {
        new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(VelodeIdentityAutoConfiguration.class))
            .withBean(ConnectionStore.class, UnusedStore::new)
            .withPropertyValues(
                "velode.identity.url=http://localhost:1/o/" + ORGANIZATION,
                "velode.identity.app-url=" + APP_URL)
            .run(context -> {
                assertThat(context).hasNotFailed();
                assertThat(context.getBean(VelodeIdentityProperties.class).signedOutPage()).isEqualTo("/");
                MockHttpServletRequest signOut = new MockHttpServletRequest("POST", "/velode-identity/logout");
                signOut.addHeader("Origin", APP_URL);
                MockHttpServletResponse signedOut = new MockHttpServletResponse();

                context.getBean(VelodeIdentityFilter.class).doFilter(signOut, signedOut, new MockFilterChain());

                assertThat(signedOut.getStatus()).isEqualTo(303);
                assertThat(signedOut.getHeader("Location")).isEqualTo("/");
            });
    }

    /**
     * A servlet application serves the script for security keys with nothing of its own, even before it connects;
     * until then a passkey sign-in it starts is refused and keeps no flow.
     */
    @Test
    void should_ServeTheSecurityKeyScript_when_TheApplicationIsNotConnectedYet() {
        new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(VelodeIdentityAutoConfiguration.class))
            .withBean(ConnectionStore.class, UnusedStore::new)
            .withPropertyValues(
                "velode.identity.url=http://localhost:1/o/" + ORGANIZATION,
                "velode.identity.app-url=" + APP_URL)
            .run(context -> {
                assertThat(context).hasNotFailed();
                VelodeIdentityFilter filter = context.getBean(VelodeIdentityFilter.class);
                MockHttpServletResponse script = new MockHttpServletResponse();

                filter.doFilter(new MockHttpServletRequest("GET", "/velode-identity/webauthn.js"), script,
                    new MockFilterChain());

                assertThat(script.getStatus()).isEqualTo(200);
                assertThat(script.getContentType()).startsWith("text/javascript");
                assertThat(script.getContentAsString()).contains("VelodeIdentityKeys");

                MockHttpServletRequest start = new MockHttpServletRequest("POST", "/velode-identity/flow/passkey-options");
                start.setContentType("application/json");
                start.setContent("{}".getBytes(StandardCharsets.UTF_8));
                start.addHeader("Origin", APP_URL);
                MockHttpServletResponse refused = new MockHttpServletResponse();

                filter.doFilter(start, refused, new MockFilterChain());

                assertThat(refused.getStatus()).isEqualTo(503);
                assertThat(refused.getContentAsString()).isEqualTo("{\"error\":\"NOT_CONNECTED\"}");
                assertThat(refused.getCookies()).isEmpty();
            });
    }

    /**
     * The application names the domain it shares its sign-in under, and the connector's own addresses use it: a
     * sign-out drops the cookie of that domain, and a browser that holds one is taken to Identity with it.
     */
    @Test
    void should_ShareTheSignInUnderTheConfiguredDomain() {
        new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(VelodeIdentityAutoConfiguration.class))
            .withBean(ConnectionStore.class, UnusedStore::new)
            .withPropertyValues(
                "velode.identity.url=http://localhost:1/o/" + ORGANIZATION,
                "velode.identity.app-url=" + APP_URL,
                "velode.identity.sso-domain=Velode.IO")
            .run(context -> {
                assertThat(context).hasNotFailed();
                assertThat(context.getBean(VelodeIdentityProperties.class).ssoDomain()).isEqualTo("velode.io");
                VelodeIdentityFilter filter = context.getBean(VelodeIdentityFilter.class);
                MockHttpServletRequest signOut = new MockHttpServletRequest("POST", "/velode-identity/logout");
                signOut.addHeader("Origin", APP_URL);
                MockHttpServletResponse signedOut = new MockHttpServletResponse();

                filter.doFilter(signOut, signedOut, new MockFilterChain());

                assertThat(signedOut.getStatus()).isEqualTo(303);
                Cookie shared = signedOut.getCookie(SSO_COOKIE);
                assertThat(shared).isNotNull();
                assertThat(shared.getValue()).isEmpty();
                assertThat(shared.getDomain()).isEqualTo("velode.io");
                assertThat(shared.getPath()).isEqualTo("/");
                assertThat(shared.getMaxAge()).isZero();

                // The application is not connected, so the shared sign-in gets no session and its cookie stays.
                MockHttpServletRequest enter = new MockHttpServletRequest("GET", "/velode-identity/sso");
                enter.setParameter("returnTo", "/calendar");
                enter.setCookies(new Cookie(SSO_COOKIE, "S".repeat(43)));
                MockHttpServletResponse sent = new MockHttpServletResponse();

                filter.doFilter(enter, sent, new MockFilterChain());

                assertThat(sent.getStatus()).isEqualTo(303);
                assertThat(sent.getHeader("Location")).isEqualTo("/login?returnTo=%2Fcalendar");
                assertThat(sent.getCookies()).isEmpty();
            });
    }

    /** Unless the application names a domain it shares nothing: no cookie of a domain is set, dropped or used. */
    @Test
    void should_ShareNoSignIn_when_NoDomainIsConfigured() {
        new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(VelodeIdentityAutoConfiguration.class))
            .withBean(ConnectionStore.class, UnusedStore::new)
            .withPropertyValues(
                "velode.identity.url=http://localhost:1/o/" + ORGANIZATION,
                "velode.identity.app-url=" + APP_URL)
            .run(context -> {
                assertThat(context).hasNotFailed();
                assertThat(context.getBean(VelodeIdentityProperties.class).ssoDomain()).isNull();
                VelodeIdentityFilter filter = context.getBean(VelodeIdentityFilter.class);
                MockHttpServletRequest signOut = new MockHttpServletRequest("POST", "/velode-identity/logout");
                signOut.addHeader("Origin", APP_URL);
                signOut.setCookies(new Cookie(SSO_COOKIE, "S".repeat(43)));
                MockHttpServletResponse signedOut = new MockHttpServletResponse();

                filter.doFilter(signOut, signedOut, new MockFilterChain());

                assertThat(signedOut.getStatus()).isEqualTo(303);
                assertThat(signedOut.getCookie(VelodeIdentity.ACCESS_COOKIE).getMaxAge()).isZero();
                assertThat(signedOut.getCookie(VelodeIdentity.REFRESH_COOKIE).getMaxAge()).isZero();
                assertThat(signedOut.getCookie(SSO_COOKIE)).isNull();
                assertThat(signedOut.getCookies()).hasSize(2);

                MockHttpServletRequest enter = new MockHttpServletRequest("GET", "/velode-identity/sso");
                enter.setParameter("returnTo", "/calendar");
                enter.setCookies(new Cookie(SSO_COOKIE, "S".repeat(43)));
                MockHttpServletResponse sent = new MockHttpServletResponse();

                filter.doFilter(enter, sent, new MockFilterChain());

                assertThat(sent.getStatus()).isEqualTo(303);
                assertThat(sent.getHeader("Location")).isEqualTo("/login?returnTo=%2Fcalendar");
                assertThat(sent.getCookies()).isEmpty();
            });
    }

    /** A domain the application does not live under is a mistake in its settings, told at startup. */
    @Test
    void should_NotStart_when_TheSsoDomainIsNotOneTheApplicationLivesUnder() {
        for (String domain : new String[] {"evil.example", "io", "agenda.velode.io"}) {
            new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(VelodeIdentityAutoConfiguration.class))
                .withBean(ConnectionStore.class, UnusedStore::new)
                .withPropertyValues(
                    "velode.identity.url=http://localhost:1/o/" + ORGANIZATION,
                    "velode.identity.app-url=" + APP_URL,
                    "velode.identity.sso-domain=" + domain)
                .run(context -> {
                    assertThat(context).as(domain).hasFailed();
                    assertThat(context.getStartupFailure()).as(domain).rootCause()
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("velode.identity.sso-domain");
                });
        }
    }

    private static String storeId(String url, String appUrl) {
        return VelodeIdentityAutoConfiguration.storeId(properties(url, appUrl));
    }

    private static String formerStoreId(String url, String appUrl) {
        return VelodeIdentityAutoConfiguration.formerStoreId(properties(url, appUrl));
    }

    private static VelodeIdentityProperties properties(String url, String appUrl) {
        return new VelodeIdentityProperties(url, appUrl, null, null, null, null, null, null, null, null);
    }

    /** A store nothing is kept in: the application of these tests never connects. */
    private static final class UnusedStore implements ConnectionStore {

        @Override
        public Optional<String> load() {
            return Optional.empty();
        }

        @Override
        public boolean create(String value) {
            return false;
        }

        @Override
        public boolean compareAndSet(String expected, String updated) {
            return false;
        }
    }
}
