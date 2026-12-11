package com.velode.identity.connector;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.velode.identity.connector.VelodeIdentity.IdentityUser;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

/**
 * Checks the access tokens Identity signs for this application, here, without asking Identity: who signed it, for
 * which organization and application, and until when. The keys come from Identity and are kept in memory.
 */
class JwtValidator {

    /** The type RFC 9068 gives an access token, so that no other token Identity signs passes for one. */
    static final JOSEObjectType ACCESS_TOKEN = new JOSEObjectType("at+jwt");

    /** Clocks of different machines disagree a little; no more than this is forgiven. */
    static final Duration CLOCK_SKEW = Duration.ofSeconds(60);
    /** Keys are read again this often, so that a key Identity withdrew stops being accepted. */
    private static final Duration KEYS_KEPT = Duration.ofMinutes(5);
    /** A token signed with a key not read yet makes the keys be read again, but not more often than this. */
    private static final Duration KEYS_RETRY = Duration.ofMinutes(1);
    /** While the keys could never be read, a request does not wait for Identity more often than this. */
    private static final Duration FIRST_KEYS_RETRY = Duration.ofSeconds(5);
    /** Far longer than any token Identity signs; anything longer is not one. */
    private static final int MAX_TOKEN_LENGTH = 8192;

    private final IdentityClient client;
    private final String organizationId;
    private final Clock clock;
    private volatile Keys keys = new Keys(null, Instant.MIN, Instant.MIN);

    JwtValidator(IdentityClient client, String organizationId, Clock clock) {
        this.client = client;
        this.organizationId = organizationId.toLowerCase(Locale.ROOT);
        this.clock = clock;
    }

    /**
     * The access token's user and session, when Identity signed it for this application and it has not expired.
     *
     * @param appSlug this application, as Identity names it
     * @param grace how long after its expiry the token is still taken: zero, unless Identity cannot be reached
     * @throws IdentityUnavailableException when no key was ever read from Identity
     */
    Optional<AccessToken> validate(String token, String appSlug, Duration grace) {
        if (token == null || token.isBlank() || token.length() > MAX_TOKEN_LENGTH || appSlug == null) {
            return Optional.empty();
        }
        SignedJWT jwt;
        JWTClaimsSet claims;
        try {
            jwt = SignedJWT.parse(token);
            claims = jwt.getJWTClaimsSet();
        } catch (ParseException exception) {
            return Optional.empty();
        }
        JWSHeader header = jwt.getHeader();
        if (!JWSAlgorithm.ES256.equals(header.getAlgorithm()) || !ACCESS_TOKEN.equals(header.getType())
            || header.getKeyID() == null || !signedBy(jwt, header.getKeyID())) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        Date expires = claims.getExpirationTime();
        Date notBefore = claims.getNotBeforeTime();
        List<String> audience = claims.getAudience();
        try {
            if (!client.discovery().issuer().equals(claims.getIssuer()) || audience == null || !audience.contains(appSlug)
                || !(claims.getClaim("org") instanceof String org) || !organizationId.equals(org.toLowerCase(Locale.ROOT))
                || expires == null || now.isAfter(expires.toInstant().plus(CLOCK_SKEW).plus(grace))
                || (notBefore != null && now.isBefore(notBefore.toInstant().minus(CLOCK_SKEW)))) {
                return Optional.empty();
            }
            String email = claims.getStringClaim("email");
            String session = claims.getStringClaim("sid");
            if (claims.getSubject() == null || email == null || session == null) {
                return Optional.empty();
            }
            Date authTime = claims.getDateClaim("auth_time");
            return Optional.of(new AccessToken(
                new IdentityUser(UUID.fromString(claims.getSubject()), email), UUID.fromString(session),
                expires.toInstant(), authTime == null ? null : authTime.toInstant()));
        } catch (ParseException | IllegalArgumentException exception) {
            return Optional.empty();
        }
    }

    private boolean signedBy(SignedJWT jwt, String keyId) {
        ECKey key = key(keyId);
        if (key == null) {
            return false;
        }
        try {
            return jwt.verify(new ECDSAVerifier(key.toECPublicKey()));
        } catch (JOSEException exception) {
            return false;
        }
    }

    /** The organization's key of that id, reading the keys again when they are old or do not have it yet. */
    private ECKey key(String keyId) {
        Instant now = clock.instant();
        Keys known = keys;
        if (known.set() == null ? !now.isBefore(known.triedAt().plus(FIRST_KEYS_RETRY))
            : !now.isBefore(known.readAt().plus(KEYS_KEPT)) && !now.isBefore(known.triedAt().plus(KEYS_RETRY))) {
            known = read(known);
        }
        ECKey key = find(known, keyId);
        if (key == null && known.set() != null && !now.isBefore(known.triedAt().plus(KEYS_RETRY))) {
            // Identity may have started signing with a new key since they were read.
            known = read(known);
            key = find(known, keyId);
        }
        if (known.set() == null) {
            throw new IdentityUnavailableException(
                "The keys of Velode Identity could not be read, so no access token can be checked", null);
        }
        return key;
    }

    private static ECKey find(Keys known, String keyId) {
        if (known.set() == null) {
            return null;
        }
        JWK key = known.set().getKeyByKeyId(keyId);
        return key instanceof ECKey ec && Curve.P_256.equals(ec.getCurve()) && !ec.isPrivate()
            && (ec.getKeyUse() == null || KeyUse.SIGNATURE.equals(ec.getKeyUse()))
            && (ec.getAlgorithm() == null || JWSAlgorithm.ES256.equals(ec.getAlgorithm())) ? ec : null;
    }

    /** One request reads the keys; the others take what it read, or what was known before when it failed. */
    private synchronized Keys read(Keys stale) {
        if (keys != stale) {
            return keys;
        }
        Instant now = clock.instant();
        try {
            Keys read = new Keys(JWKSet.parse(client.signingKeys()), now, now);
            keys = read;
            return read;
        } catch (ParseException | IdentityUnavailableException exception) {
            Keys kept = new Keys(stale.set(), stale.readAt(), now);
            keys = kept;
            return kept;
        }
    }

    /**
     * What an access token says.
     *
     * @param sessionId the session at Identity the token belongs to
     * @param authTime when the user signed in to get the session, when Identity says
     */
    record AccessToken(IdentityUser user, UUID sessionId, Instant expiresAt, Instant authTime) {
    }

    /** @param set the keys, null while they could never be read */
    private record Keys(JWKSet set, Instant readAt, Instant triedAt) {
    }
}
