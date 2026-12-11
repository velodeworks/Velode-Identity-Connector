package com.velode.identity.connector;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The only settings a connected application provides. None of them is a lasting secret: the invitation only gives
 * the right to ask for a connection, once and within the hour it is valid, and can be removed from the
 * configuration once the application is connected.
 *
 * @param url organization address copied from the Identity panel, such as {@code https://iam.velode.io/o/{organizationId}}
 * @param appUrl public HTTPS origin of this application
 * @param name name suggested to the administrator; defaults to {@code spring.application.name}
 * @param keyRotation how often the connector replaces its own key
 * @param renewBefore how long before its access token expires a session in use is renewed; three minutes unless
 *     configured
 * @param outageGrace how long after it expired an access token is still taken while Identity cannot be reached to
 *     renew it, so that users at work are not stopped by a short outage; one hour unless configured, zero never
 * @param invitation one-use invitation an administrator created in the Identity panel for this application's
 *     address; only needed to ask for a new connection
 * @param loginPage path of this application's own sign-in page, where a provider sign-in that needs another step or
 *     failed returns the browser; defaults to {@code /login}
 * @param signedOutPage path of this application a sign-out leaves the browser at; defaults to {@code /}
 */
@ConfigurationProperties(prefix = "velode.identity")
public record VelodeIdentityProperties(
    String url, String appUrl, String name, Duration keyRotation, Duration renewBefore, Duration outageGrace,
    String invitation, String loginPage, String signedOutPage, String ssoDomain
) {

    private static final String ORGANIZATION_SEGMENT = "/o/";
    /** 32 random bytes as Identity writes them, in unpadded base64url. */
    private static final Pattern INVITATION = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final Duration DEFAULT_RENEW_BEFORE = Duration.ofMinutes(3);
    /** Identity's access tokens last fifteen minutes; renewing earlier than this would renew on every request. */
    private static final Duration LONGEST_RENEW_BEFORE = Duration.ofMinutes(10);
    private static final Duration DEFAULT_OUTAGE_GRACE = Duration.ofHours(1);
    /** While Identity is unreachable a revoked session lasts this long at most, so it stays bounded. */
    private static final Duration LONGEST_OUTAGE_GRACE = Duration.ofHours(24);
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");
    private static final String DEFAULT_LOGIN_PAGE = "/login";
    private static final String DEFAULT_SIGNED_OUT_PAGE = "/";
    /** A path of this application only: the connector sends browsers there, adding its own query to the sign-in page. */
    private static final Pattern PAGE = Pattern.compile("/(?!/)[A-Za-z0-9._~!$&'()*+,;=:@%/-]*");
    private static final Pattern DOMAIN_LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");

    public VelodeIdentityProperties {
        url = withoutTrailingSlash(url);
        appUrl = withoutTrailingSlash(appUrl);
        keyRotation = keyRotation == null ? Duration.ofDays(30) : keyRotation;
        renewBefore = renewBefore == null ? DEFAULT_RENEW_BEFORE : renewBefore;
        if (renewBefore.isNegative() || renewBefore.compareTo(LONGEST_RENEW_BEFORE) > 0) {
            throw new IllegalStateException("velode.identity.renew-before must be between 0 and "
                + LONGEST_RENEW_BEFORE.toMinutes() + " minutes");
        }
        outageGrace = outageGrace == null ? DEFAULT_OUTAGE_GRACE : outageGrace;
        if (outageGrace.isNegative() || outageGrace.compareTo(LONGEST_OUTAGE_GRACE) > 0) {
            throw new IllegalStateException("velode.identity.outage-grace must be between 0 and "
                + LONGEST_OUTAGE_GRACE.toHours() + " hours");
        }
        if (url == null || !url.contains(ORGANIZATION_SEGMENT)) {
            throw new IllegalStateException(
                "velode.identity.url must be the organization address from the Identity panel, ending in /o/{organizationId}");
        }
        secure(url, "velode.identity.url");
        if (appUrl == null || !secure(appUrl, "velode.identity.app-url").getRawPath().isEmpty()) {
            throw new IllegalStateException(
                "velode.identity.app-url must be the public origin of this application, such as https://app.example.com");
        }
        invitation = invitation == null || invitation.isBlank() ? null : invitation.trim();
        if (invitation != null && !INVITATION.matcher(invitation).matches()) {
            throw new IllegalStateException("velode.identity.invitation must be the invitation copied from the Identity"
                + " panel: 43 letters, digits, hyphens or underscores");
        }
        loginPage = loginPage == null || loginPage.isBlank() ? DEFAULT_LOGIN_PAGE : loginPage.trim();
        if (!PAGE.matcher(loginPage).matches()) {
            throw new IllegalStateException("velode.identity.login-page must be a path of this application, such as"
                + " /login, without a query or fragment");
        }
        signedOutPage = signedOutPage == null || signedOutPage.isBlank() ? DEFAULT_SIGNED_OUT_PAGE : signedOutPage.trim();
        if (!PAGE.matcher(signedOutPage).matches()) {
            throw new IllegalStateException("velode.identity.signed-out-page must be a path of this application, such"
                + " as /signed-out, without a query or fragment");
        }
        ssoDomain = ssoDomain == null || ssoDomain.isBlank() ? null : ssoDomain.trim().toLowerCase(Locale.ROOT);
        if (ssoDomain != null) {
            String host = URI.create(appUrl).getHost().toLowerCase(Locale.ROOT);
            if (!isDomain(ssoDomain)
                || !(host.equals(ssoDomain) || host.endsWith("." + ssoDomain))) {
                throw new IllegalStateException("velode.identity.sso-domain must be the host of"
                    + " velode.identity.app-url or a parent domain of it, such as example.com");
            }
        }
    }

    /** The organization the address names, in lower case: the same organization however the address spells it. */
    String organizationId() {
        return url.substring(url.lastIndexOf(ORGANIZATION_SEGMENT) + ORGANIZATION_SEGMENT.length())
            .toLowerCase(Locale.ROOT);
    }

    /** The invitation is a secret until it is used or expires, so it stays out of anything that prints the settings. */
    @Override
    public String toString() {
        return "VelodeIdentityProperties[url=" + url + ", appUrl=" + appUrl + ", loginPage=" + loginPage + "]";
    }

    /** This application's origin as browsers name it in the {@code Origin} header. */
    String appOrigin() {
        URI uri = URI.create(appUrl);
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        boolean defaultPort = uri.getPort() == -1 || uri.getPort() == ("https".equals(scheme) ? 443 : 80);
        return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + uri.getPort());
    }

    /**
     * Session tokens and connection keys travel to these addresses, so they must be HTTPS. Plain HTTP is accepted
     * only on this machine, for development.
     */
    private static URI secure(String value, String property) {
        URI uri;
        try {
            uri = new URI(value);
        } catch (URISyntaxException exception) {
            throw new IllegalStateException(property + " is not a valid URL", exception);
        }
        if (uri.getScheme() == null || uri.getHost() == null
            || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalStateException(property + " must be an absolute URL without credentials, query or fragment");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if (!"https".equals(scheme)
            && !("http".equals(scheme) && LOOPBACK_HOSTS.contains(uri.getHost().toLowerCase(Locale.ROOT)))) {
            throw new IllegalStateException(property + " must use https; plain http is only accepted for localhost");
        }
        return uri;
    }

    private static String withoutTrailingSlash(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
    }

    /** A domain name of two labels or more whose last one is no number: a cookie cannot be shared under less. */
    private static boolean isDomain(String domain) {
        String[] labels = domain.split("\\.", -1);
        if (domain.length() > 253 || labels.length < 2) {
            return false;
        }
        for (String label : labels) {
            if (!DOMAIN_LABEL.matcher(label).matches()) {
                return false;
            }
        }
        return !Character.isDigit(labels[labels.length - 1].charAt(0));
    }
}
