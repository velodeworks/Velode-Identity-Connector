package com.velode.identity.connector;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Session tokens and connection keys only travel over HTTPS, except to this machine during development.
 */
class VelodeIdentityPropertiesTest {

    private static final String ORGANIZATION_URL = "https://iam.velode.io/o/891602e0-f43a-41de-a768-281aeaf8b913";
    private static final String APP_URL = "https://lista.velode.io";

    @Test
    void should_AcceptHttpsAddressesWithoutTheirTrailingSlash() {
        VelodeIdentityProperties properties = new VelodeIdentityProperties(ORGANIZATION_URL + "/", APP_URL + "/", null, null, null, null, null, null);

        assertThat(properties.url()).isEqualTo(ORGANIZATION_URL);
        assertThat(properties.appUrl()).isEqualTo(APP_URL);
    }

    @Test
    void should_TrustAConfirmationBriefly_when_NothingElseIsConfigured() {
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, null, null, null).verificationCache())
            .isEqualTo(Duration.ofSeconds(5));
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, Duration.ZERO, null, null, null).verificationCache())
            .isZero();
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, Duration.ofMinutes(1), null, null, null)
            .verificationCache()).isEqualTo(Duration.ofMinutes(1));
    }

    @Test
    void should_RememberManySessions_when_NothingElseIsConfigured() {
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, null, null, null).verificationCacheSize())
            .isEqualTo(100_000);
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, 7, null, null).verificationCacheSize())
            .isEqualTo(7);
        assertThatThrownBy(() -> new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, 0, null, null))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("velode.identity.verification-cache-size must be at least 1");
    }

    @ParameterizedTest
    @ValueSource(strings = {"-PT1S", "PT1M1S", "PT1H"})
    void should_RefuseToStart_when_AConfirmationWouldBeTrustedForTooLong(String kept) {
        assertThatThrownBy(() -> new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, Duration.parse(kept), null, null, null))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("velode.identity.verification-cache must be between 0 and 60 seconds");
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "HTTP://LOCALHOST"})
    void should_AcceptPlainHttp_when_AddressIsThisMachine(String local) {
        assertThat(new VelodeIdentityProperties(local + "/o/organization", local, null, null, null, null, null, null).appUrl()).isEqualTo(local);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "http://iam.velode.io/o/organization",
        "ftp://iam.velode.io/o/organization",
        "https://user:password@iam.velode.io/o/organization",
        "https://iam.velode.io/o/organization?next=https://evil.example",
        "https://iam.velode.io/o/organization#fragment",
        "//iam.velode.io/o/organization",
        "https://iam.velode.io/organizations/organization",
        "https://iam velode.io/o/organization"
    })
    void should_RefuseOrganizationAddress_when_ItIsNotSecureOrNotAnOrganization(String url) {
        assertThatThrownBy(() -> new VelodeIdentityProperties(url, APP_URL, null, null, null, null, null, null))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("velode.identity.url");
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "http://lista.velode.io",
        "https://lista.velode.io/app",
        "https://lista.velode.io?x=1",
        "https://user@lista.velode.io",
        "lista.velode.io",
        " "
    })
    void should_RefuseApplicationAddress_when_ItIsNotAnHttpsOrigin(String appUrl) {
        assertThatThrownBy(() -> new VelodeIdentityProperties(ORGANIZATION_URL, appUrl, null, null, null, null, null, null))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("velode.identity.app-url");
    }

    /** An application that is already connected needs no invitation, so none is the ordinary case. */
    @Test
    void should_TakeTheInvitationAsIdentityIssuedIt_when_OneIsConfigured() {
        String invitation = "aZ0_-".repeat(8) + "abc";

        assertThat(withInvitation(invitation).invitation()).isEqualTo(invitation);
        assertThat(withInvitation(" " + invitation + "\n").invitation()).isEqualTo(invitation);
        assertThat(withInvitation(null).invitation()).isNull();
        assertThat(withInvitation(" ").invitation()).isNull();
        assertThat(withInvitation(invitation).toString()).doesNotContain(invitation);
    }

    /** A value cut short or mistyped is told apart at startup from one Identity would refuse an hour later. */
    @Test
    void should_RefuseToStart_when_InvitationIsNotOneIdentityIssues() {
        for (String invitation : List.of("I".repeat(42), "I".repeat(44), "I".repeat(42) + "=", "I".repeat(42) + "+",
            "I".repeat(42) + "/", "I".repeat(21) + " " + "I".repeat(21))) {
            assertThatThrownBy(() -> withInvitation(invitation)).as(invitation)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("velode.identity.invitation must be the invitation copied from the Identity panel: "
                    + "43 letters, digits, hyphens or underscores");
        }
    }

    @Test
    void should_SendProviderSignInsBackToLogin_when_NoSignInPageIsConfigured() {
        assertThat(withLoginPage(null).loginPage()).isEqualTo("/login");
        assertThat(withLoginPage(" ").loginPage()).isEqualTo("/login");
        assertThat(withLoginPage(" /sign-in ").loginPage()).isEqualTo("/sign-in");
        assertThat(withLoginPage("/").loginPage()).isEqualTo("/");
        assertThat(withLoginPage("/account/sign-in").loginPage()).isEqualTo("/account/sign-in");
    }

    /** The connector sends browsers to this page with a query of its own, so it must be a path of this application. */
    @ParameterizedTest
    @ValueSource(strings = {
        "login",
        "//evil.example",
        "///evil.example",
        "/\\evil.example",
        "https://evil.example/login",
        "/login?step=totp",
        "/login#top",
        "/log in",
        "/login\r\nSet-Cookie: injected=1"
    })
    void should_RefuseToStart_when_LoginPageIsNotAPathOfThisApplication(String loginPage) {
        assertThatThrownBy(() -> withLoginPage(loginPage))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("velode.identity.login-page");
    }

    private static VelodeIdentityProperties withLoginPage(String loginPage) {
        return new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, null, null, loginPage);
    }

    private static VelodeIdentityProperties withInvitation(String invitation) {
        return new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, null, invitation, null);
    }
}
