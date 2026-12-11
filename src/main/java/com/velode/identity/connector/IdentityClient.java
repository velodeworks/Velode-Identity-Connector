package com.velode.identity.connector;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
import com.nimbusds.jose.util.JSONObjectUtils;
import org.springframework.boot.json.JsonParseException;

/**
 * Sends the connector's JSON calls to one organization of Identity.
 */
class IdentityClient {

    private static final String KEY_HEADER = "X-Server-Connection-Key";
    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    /**
     * Identity's answers stay under 2 KB. Something broken or hostile in front of it could send far more, and every
     * application would hold it in memory, so the rest of a longer answer is not read.
     */
    private static final int MAX_RESPONSE_BYTES = 64 * 1024;

    private static final String DISCOVERY_PATH = "/.well-known/velode-identity";
    private static final String ORGANIZATION_SEGMENT = "/o/";

    private final String organizationUrl;
    /** Read from Identity once and kept: a process that must read it again is restarted. */
    private volatile Discovery discovery;
    // A redirect could carry the connection key to another host, so Identity's answer is taken as it is.
    private final HttpClient http = HttpClient.newBuilder()
        .connectTimeout(TIMEOUT)
        .followRedirects(HttpClient.Redirect.NEVER)
        .build();

    /** @param organizationUrl the organization address from the Identity panel, the only one this application is given */
    IdentityClient(String organizationUrl) {
        this.organizationUrl = organizationUrl;
    }

    /** Returns the HTTP status with the {@code data} object of a success or the fields of an error. */
    Response post(String path, String key, Map<String, String> body) {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(apiUrl() + path))
            .timeout(TIMEOUT)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(json(body)));
        if (key != null) {
            request.header(KEY_HEADER, key);
        }
        return send(request.build());
    }

    /**
     * Where Identity says the organization's calls go. Identity tells; the connector deduces nothing from the
     * address it was given. It must be on the host of that address, since tokens and the connection key travel there.
     */
    private String apiUrl() {
        return discovery().apiUrl();
    }

    /**
     * What Identity says of the organization: where its calls go, who signs its access tokens and where the keys
     * that check them are published. Read once and kept: a process that must read it again is restarted.
     */
    Discovery discovery() {
        Discovery known = discovery;
        if (known != null) {
            return known;
        }
        Response response = send(HttpRequest.newBuilder(URI.create(organizationUrl + DISCOVERY_PATH))
            .timeout(TIMEOUT)
            .header("Accept", "application/json")
            .GET()
            .build());
        String told = response.text("apiUrl");
        String issuer = response.text("issuer");
        String jwksUri = response.text("jwksUri");
        String organizationId = organizationUrl.substring(
            organizationUrl.lastIndexOf(ORGANIZATION_SEGMENT) + ORGANIZATION_SEGMENT.length());
        if (response.status() != 200 || !organizationId.equalsIgnoreCase(response.text("organizationId"))
            || !onIdentityHost(told) || !onIdentityHost(jwksUri) || issuer == null
            || !issuer.toLowerCase(Locale.ROOT).endsWith(ORGANIZATION_SEGMENT + organizationId.toLowerCase(Locale.ROOT))) {
            throw new IdentityUnavailableException("Velode Identity did not say where the organization at "
                + organizationUrl + " is reached; check velode.identity.url and that Identity is up to date", null);
        }
        Discovery read = new Discovery(told, issuer, jwksUri);
        discovery = read;
        return read;
    }

    /**
     * The keys Identity signs the organization's access tokens with, as the JSON text of a JWK set. They are public,
     * so no key goes with the request.
     */
    String signingKeys() {
        String jwksUri = discovery().jwksUri();
        try {
            HttpResponse<InputStream> response = http.send(HttpRequest.newBuilder(URI.create(jwksUri))
                .timeout(TIMEOUT)
                .header("Accept", "application/json")
                .GET()
                .build(), HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream answer = response.body()) {
                byte[] bytes = answer.readNBytes(MAX_RESPONSE_BYTES + 1);
                if (response.statusCode() != 200 || bytes.length > MAX_RESPONSE_BYTES) {
                    throw new IdentityUnavailableException(
                        "Velode Identity did not give the keys of the organization at " + organizationUrl, null);
                }
                return new String(bytes, StandardCharsets.UTF_8);
            }
        } catch (IOException exception) {
            throw new IdentityUnavailableException("Velode Identity could not be reached", exception);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IdentityUnavailableException("Interrupted while calling Velode Identity", exception);
        }
    }

    /** Whether the address Identity names is on the host this application was given. */
    private boolean onIdentityHost(String candidate) {
        if (candidate == null) {
            return false;
        }
        try {
            URI given = URI.create(organizationUrl);
            URI told = URI.create(candidate);
            return told.getRawUserInfo() == null && told.getRawFragment() == null && told.getRawQuery() == null
                && given.getScheme().equalsIgnoreCase(told.getScheme())
                && given.getHost().equalsIgnoreCase(told.getHost())
                && given.getPort() == told.getPort();
        } catch (IllegalArgumentException | NullPointerException exception) {
            return false;
        }
    }

    private Response send(HttpRequest request) {
        try {
            HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream answer = response.body()) {
                byte[] bytes = answer.readNBytes(MAX_RESPONSE_BYTES + 1);
                if (bytes.length > MAX_RESPONSE_BYTES) {
                    throw new IdentityUnavailableException(
                        "Velode Identity answered with more than " + MAX_RESPONSE_BYTES + " bytes", null);
                }
                return new Response(response.statusCode(),
                    data(response.statusCode(), new String(bytes, StandardCharsets.UTF_8)));
            }
        } catch (IOException exception) {
            throw new IdentityUnavailableException("Velode Identity could not be reached", exception);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IdentityUnavailableException("Interrupted while calling Velode Identity", exception);
        }
    }

    private static Map<String, Object> data(int status, String text) {
        if (text.isBlank()) {
            return Map.of();
        }
        Map<String, Object> body;
        try {
            body = parse(text);
        } catch (JsonParseException exception) {
            // A proxy in front of Identity answered; only the status is meaningful.
            return Map.of();
        }
        return (status == 200 ? body.get("data") : body) instanceof Map<?, ?> data
            ? data.entrySet().stream()
                .filter(entry -> entry.getValue() != null)
                .collect(Collectors.toMap(entry -> String.valueOf(entry.getKey()), Map.Entry::getValue))
            : Map.of();
    }

    /**
     * Reads a JSON object strictly, as the standard has it, with the parser that also reads Identity's tokens. A null
     * field is an absent one, at any depth.
     */
    static Map<String, Object> parse(String text) {
        if (!text.strip().startsWith("{")) {
            throw new JsonParseException(new IllegalArgumentException("Not a JSON object"));
        }
        Map<String, Object> object;
        try {
            object = JSONObjectUtils.parse(text);
        } catch (java.text.ParseException | RuntimeException exception) {
            throw new JsonParseException(exception);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> kept = (Map<String, Object>) withoutNulls(object);
        return kept;
    }

    private static Object withoutNulls(Object value) {
        if (value instanceof Map<?, ?> object) {
            Map<String, Object> kept = new LinkedHashMap<>();
            object.forEach((name, field) -> {
                if (field != null) {
                    kept.put(String.valueOf(name), withoutNulls(field));
                }
            });
            return kept;
        }
        if (value instanceof List<?> values) {
            return values.stream().filter(java.util.Objects::nonNull).map(IdentityClient::withoutNulls).toList();
        }
        return value;
    }

    /**
     * An object: booleans as they are, lists as arrays, objects inside them as objects and every other value as
     * escaped text, which is all the connector writes.
     */
    static String json(Map<String, ?> body) {
        return body.entrySet().stream()
            .map(entry -> '"' + entry.getKey() + "\":" + value(entry.getValue()))
            .collect(Collectors.joining(",", "{", "}"));
    }

    private static String value(Object value) {
        if (value instanceof Boolean flag) {
            return flag.toString();
        }
        if (value instanceof Map<?, ?> object) {
            return object.entrySet().stream()
                .map(entry -> '"' + escape(String.valueOf(entry.getKey())) + "\":" + value(entry.getValue()))
                .collect(Collectors.joining(",", "{", "}"));
        }
        if (value instanceof Collection<?> values) {
            return values.stream().map(IdentityClient::value).collect(Collectors.joining(",", "[", "]"));
        }
        return '"' + escape(String.valueOf(value)) + '"';
    }

    private static String escape(String value) {
        StringBuilder escaped = new StringBuilder(value.length());
        for (char character : value.toCharArray()) {
            if (character == '"' || character == '\\') {
                escaped.append('\\').append(character);
            } else if (character < 0x20) {
                escaped.append(String.format("\\u%04x", (int) character));
            } else {
                escaped.append(character);
            }
        }
        return escaped.toString();
    }

    /**
     * @param apiUrl the base of the calls this application makes with its connection key
     * @param issuer who signs the organization's access tokens, as their {@code iss} names it
     * @param jwksUri where the keys that check them are published
     */
    record Discovery(String apiUrl, String issuer, String jwksUri) {
    }

    record Response(int status, Map<String, Object> data) {

        /** Identity refused the connection key itself, not the user token or code sent with it. */
        boolean keyRefused() {
            return status == 401 && "INVALID_CONNECTION_KEY".equals(text("error"));
        }

        /** Identity has not seen the key and was not sent an invitation it accepts for this application. */
        boolean invitationRequired() {
            return status == 403 && "CONNECTION_INVITATION_REQUIRED".equals(text("error"));
        }

        String text(String field) {
            Object value = data.get(field);
            return value == null ? null : value.toString();
        }

        /** The texts of an array field; empty when the field is missing or not an array. */
        List<String> texts(String field) {
            return data.get(field) instanceof List<?> values
                ? values.stream().filter(String.class::isInstance).map(String.class::cast).toList()
                : List.of();
        }

        /** The objects of an array field; empty when the field is missing or not an array. */
        List<Map<?, ?>> objects(String field) {
            return data.get(field) instanceof List<?> values
                ? values.stream().filter(Map.class::isInstance).<Map<?, ?>>map(Map.class::cast).toList()
                : List.of();
        }
    }
}
