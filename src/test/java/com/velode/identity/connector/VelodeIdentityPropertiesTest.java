package com.velode.identity.connector;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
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
        VelodeIdentityProperties properties = new VelodeIdentityProperties(ORGANIZATION_URL + "/", APP_URL + "/", null, null, null, null, null, null, null, null);

        assertThat(properties.url()).isEqualTo(ORGANIZATION_URL);
        assertThat(properties.appUrl()).isEqualTo(APP_URL);
    }

    @Test
    void should_TrustAConfirmationBriefly_when_NothingElseIsConfigured() {
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, null, null, null, null, null).verificationCache())
            .isEqualTo(Duration.ofSeconds(5));
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, Duration.ZERO, null, null, null, null, null).verificationCache())
            .isZero();
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, Duration.ofMinutes(1), null, null, null, null, null)
            .verificationCache()).isEqualTo(Duration.ofMinutes(1));
    }

    @Test
    void should_RememberManySessions_when_NothingElseIsConfigured() {
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, null, null, null, null, null).verificationCacheSize())
            .isEqualTo(100_000);
        assertThat(new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, 7, null, null, null, null).verificationCacheSize())
            .isEqualTo(7);
        assertThatThrownBy(() -> new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, 0, null, null, null, null))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("velode.identity.verification-cache-size must be at least 1");
    }

    @ParameterizedTest
    @ValueSource(strings = {"-PT1S", "PT1M1S", "PT1H"})
    void should_RefuseToStart_when_AConfirmationWouldBeTrustedForTooLong(String kept) {
        assertThatThrownBy(() -> new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, Duration.parse(kept), null, null, null, null, null))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("velode.identity.verification-cache must be between 0 and 60 seconds");
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080", "HTTP://LOCALHOST"})
    void should_AcceptPlainHttp_when_AddressIsThisMachine(String local) {
        assertThat(new VelodeIdentityProperties(local + "/o/organization", local, null, null, null, null, null, null, null, null).appUrl()).isEqualTo(local);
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
        assertThatThrownBy(() -> new VelodeIdentityProperties(url, APP_URL, null, null, null, null, null, null, null, null))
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
        assertThatThrownBy(() -> new VelodeIdentityProperties(ORGANIZATION_URL, appUrl, null, null, null, null, null, null, null, null))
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

    /** A sign-out leaves the browser at home unless the application has a page of its own for it. */
    @Test
    void should_LeaveSignedOutUsersAtHome_when_NoSignedOutPageIsConfigured() {
        assertThat(withSignedOutPage(null).signedOutPage()).isEqualTo("/");
        assertThat(withSignedOutPage("").signedOutPage()).isEqualTo("/");
        assertThat(withSignedOutPage(" ").signedOutPage()).isEqualTo("/");
        assertThat(withSignedOutPage("/").signedOutPage()).isEqualTo("/");
        assertThat(withSignedOutPage(" /signed-out ").signedOutPage()).isEqualTo("/signed-out");
        assertThat(withSignedOutPage("/account/signed-out").signedOutPage()).isEqualTo("/account/signed-out");
        // Each page is its own setting.
        assertThat(withSignedOutPage("/signed-out").loginPage()).isEqualTo("/login");
        assertThat(withLoginPage("/sign-in").signedOutPage()).isEqualTo("/");
    }

    /** The connector sends browsers to this page, so it must be a path of this application and of nothing else. */
    @ParameterizedTest
    @ValueSource(strings = {
        "signed-out",
        "//evil.example",
        "///evil.example",
        "/\\evil.example",
        "https://evil.example/signed-out",
        "https://iam.velode.io/o/891602e0-f43a-41de-a768-281aeaf8b913/logout",
        "/signed-out?from=app",
        "/signed-out#top",
        "/signed out",
        "/signed-out\r\nSet-Cookie: injected=1"
    })
    void should_RefuseToStart_when_SignedOutPageIsNotAPathOfThisApplication(String signedOutPage) {
        assertThatThrownBy(() -> withSignedOutPage(signedOutPage))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("velode.identity.signed-out-page");
    }

    /** The same organization, however the address copied from the panel spells it. */
    @Test
    void should_NameTheOrganizationInLowerCase() {
        String organization = "891602E0-F43A-41DE-A768-281AEAF8B913";

        assertThat(withUrl(ORGANIZATION_URL).organizationId()).isEqualTo("891602e0-f43a-41de-a768-281aeaf8b913");
        assertThat(withUrl("https://iam.velode.io/o/" + organization).organizationId())
            .isEqualTo("891602e0-f43a-41de-a768-281aeaf8b913");
        assertThat(withUrl("https://IAM.velode.io/o/" + organization + "/").organizationId())
            .isEqualTo("891602e0-f43a-41de-a768-281aeaf8b913");
        assertThat(withUrl("http://localhost:8080/o/Organization").organizationId()).isEqualTo("organization");
        // The address itself is kept as it was given.
        assertThat(withUrl("https://iam.velode.io/o/" + organization).url()).isEqualTo("https://iam.velode.io/o/" + organization);
    }

    /** An application shares its sign-in only when it names a domain; the name is taken however it is spelled. */
    @Test
    void should_ShareNoSignIn_when_NoDomainIsConfigured() {
        assertThat(withSsoDomain(APP_URL, null).ssoDomain()).isNull();
        assertThat(withSsoDomain(APP_URL, "").ssoDomain()).isNull();
        assertThat(withSsoDomain(APP_URL, " ").ssoDomain()).isNull();
        assertThat(withSsoDomain(APP_URL, " \t\r\n").ssoDomain()).isNull();
        assertThat(withUrl(ORGANIZATION_URL).ssoDomain()).isNull();
        // An application on this machine, which has no domain to share under, starts as before.
        assertThat(withSsoDomain("http://localhost:8080", null).ssoDomain()).isNull();
        assertThat(withSsoDomain("http://[::1]:8080", " ").ssoDomain()).isNull();
    }

    /** The cookie of a shared sign-in reaches the application only under its own host or a parent domain of it. */
    @ParameterizedTest
    @CsvSource(delimiter = '|', ignoreLeadingAndTrailingWhitespace = false, value = {
        "https://lista.velode.io|velode.io|velode.io",
        "https://lista.velode.io|lista.velode.io|lista.velode.io",
        "https://lista.velode.io| velode.io |velode.io",
        "https://lista.velode.io|Velode.IO|velode.io",
        "https://lista.velode.io| LISTA.VELODE.IO |lista.velode.io",
        "https://Lista.Velode.IO|velode.io|velode.io",
        "https://LISTA.VELODE.IO|Lista.Velode.Io|lista.velode.io",
        "https://lista.velode.io:8443|velode.io|velode.io",
        "https://lista.velode.io/|velode.io|velode.io",
        "https://beta.lista.velode.io|velode.io|velode.io",
        "https://beta.lista.velode.io|lista.velode.io|lista.velode.io",
        "https://beta.lista.velode.io|beta.lista.velode.io|beta.lista.velode.io",
        "https://lista.velode.co.uk|co.uk|co.uk",
        "https://shop.xn--espaa-rta.example|xn--espaa-rta.example|xn--espaa-rta.example",
        "https://app.3com.example|3com.example|3com.example",
        "https://app.my-company.example|my-company.example|my-company.example",
        "https://velode.io|velode.io|velode.io"
    })
    void should_ShareTheSignInUnderTheApplicationsHostOrAParentDomain(String appUrl, String configured, String domain) {
        VelodeIdentityProperties properties = withSsoDomain(appUrl, configured);

        assertThat(properties.ssoDomain()).isEqualTo(domain);
        // Sharing a sign-in changes no other setting.
        assertThat(properties.loginPage()).isEqualTo("/login");
        assertThat(properties.signedOutPage()).isEqualTo("/");
        assertThat(properties.appOrigin()).isEqualTo(withSsoDomain(appUrl, null).appOrigin());
    }

    /**
     * A cookie of a domain the application does not live under never reaches it, and one of a single label, such as
     * a top-level domain, or of an address would be shared with hosts that are not the organization's.
     */
    @ParameterizedTest
    @CsvSource(delimiter = '|', ignoreLeadingAndTrailingWhitespace = false, value = {
        // Not a domain the application lives under.
        "https://lista.velode.io|evil.example",
        "https://lista.velode.io|velode.com",
        "https://lista.velode.io|agenda.velode.io",
        "https://lista.velode.io|beta.lista.velode.io",
        "https://lista.velode.io|elode.io",
        "https://lista.velode.io|a.velode.io",
        "https://lista.velode.io|ista.velode.io",
        "https://lista.velode.io|lista.velode.io.evil.example",
        "https://lista.velode.io|lista.velode",
        "https://velode.io|lista.velode.io",
        // A single label, the application's own top-level domain among them.
        "https://lista.velode.io|io",
        "https://lista.velode.io|lista",
        "http://localhost:8080|localhost",
        "https://intranet|intranet",
        // An address, not a name.
        "https://10.0.0.7|10.0.0.7",
        "https://10.0.0.7|0.0.7",
        "https://10.0.0.7|0.7",
        "http://127.0.0.1:8080|127.0.0.1",
        "http://[::1]:8080|[::1]",
        "http://[::1]:8080|::1",
        "https://lista.velode.io|velode.1",
        // Not a domain name at all.
        "https://lista.velode.io|.velode.io",
        "https://lista.velode.io|velode.io.",
        "https://lista.velode.io|.",
        "https://lista.velode.io|velode..io",
        "https://lista.velode.io|*.velode.io",
        "https://lista.velode.io|-velode.io",
        "https://lista.velode.io|velode-.io",
        "https://lista.velode.io|velode.io-",
        "https://lista.velode.io|velode_.io",
        "https://lista.velode.io|velode io",
        "https://lista.velode.io|velode.io:443",
        "https://lista.velode.io|velode.io/",
        "https://lista.velode.io|https://velode.io",
        "https://lista.velode.io|//velode.io",
        "https://lista.velode.io|lista@velode.io",
        "https://lista.velode.io|velode.io; Path=/",
        "https://lista.velode.io|velode.io,velode.com",
        "https://lista.velode.io|vélode.io",
        "https://lista.velode.io|velode.ío"
    })
    void should_RefuseToStart_when_SsoDomainIsNotADomainTheApplicationLivesUnder(String appUrl, String configured) {
        assertThatThrownBy(() -> withSsoDomain(appUrl, configured))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("velode.identity.sso-domain must be the host of velode.identity.app-url or a parent domain of"
                + " it, such as example.com");
    }

    /** Spaces and line ends around the name are dropped, as a settings file leaves them; inside it they are refused. */
    @Test
    void should_TakeTheSsoDomainWithoutTheBlanksAroundIt() {
        assertThat(withSsoDomain(APP_URL, "\tvelode.io\n").ssoDomain()).isEqualTo("velode.io");
        assertThat(withSsoDomain(APP_URL, "\r\n Velode.io \r\n").ssoDomain()).isEqualTo("velode.io");

        for (String configured : List.of("velode.io\r\nSet-Cookie: injected=1", "velode\n.io", "velode.\tio",
            "velode .io", "velode. io", "lista velode.io")) {
            assertThatThrownBy(() -> withSsoDomain(APP_URL, configured)).as(configured)
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("velode.identity.sso-domain");
        }
    }

    /** A label holds 63 characters at most, the last one included. */
    @Test
    void should_TakeLabelsOfUpTo63Characters_when_NamingTheSsoDomain() {
        String longest = "a".repeat(63);
        String tooLong = "a".repeat(64);

        assertThat(withSsoDomain("https://lista." + longest + ".io", longest + ".io").ssoDomain()).isEqualTo(longest + ".io");
        assertThat(withSsoDomain("https://lista.velode." + longest, "velode." + longest).ssoDomain())
            .isEqualTo("velode." + longest);
        assertThatThrownBy(() -> withSsoDomain("https://lista." + tooLong + ".io", tooLong + ".io"))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("velode.identity.sso-domain");
        assertThatThrownBy(() -> withSsoDomain("https://lista.velode." + tooLong, "velode." + tooLong))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("velode.identity.sso-domain");
    }

    private static VelodeIdentityProperties withSsoDomain(String appUrl, String ssoDomain) {
        String url = appUrl.startsWith("http://") ? appUrl + "/o/organization" : ORGANIZATION_URL;
        return new VelodeIdentityProperties(url, appUrl, null, null, null, null, null, null, null, ssoDomain);
    }

    private static VelodeIdentityProperties withUrl(String url) {
        return new VelodeIdentityProperties(url, APP_URL, null, null, null, null, null, null, null, null);
    }

    private static VelodeIdentityProperties withSignedOutPage(String signedOutPage) {
        return new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, null, null, null, signedOutPage, null);
    }

    private static VelodeIdentityProperties withLoginPage(String loginPage) {
        return new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, null, null, loginPage, null, null);
    }

    private static VelodeIdentityProperties withInvitation(String invitation) {
        return new VelodeIdentityProperties(ORGANIZATION_URL, APP_URL, null, null, null, null, invitation, null, null, null);
    }
}
