package com.velode.identity.connector;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.ResourcePatternResolver;

/**
 * The mail templates the application brings in {@code velode-identity/mail/} on its classpath, which the connector
 * hands Identity once the application is connected. Each is a folder named after its mail, with {@code subject.txt},
 * {@code body.html} and {@code body.txt}; inside a folder named after a language, such as {@code es/}, it is that
 * language's, otherwise it serves readers of any language:
 *
 * <pre>
 * velode-identity/mail/es/application-login/subject.txt
 * velode-identity/mail/es/application-login/body.html
 * velode-identity/mail/es/application-login/body.txt
 * </pre>
 *
 * A template is read once, when the application starts; what Identity accepts in it is Identity's to say.
 */
final class MailTemplates {

    static final String LOCATION = "velode-identity/mail/";

    private static final Set<String> MAILS =
        Set.of("application-login", "registration", "account-created", "authenticator-confirmation");
    private static final Map<String, String> PARTS = Map.of("subject.txt", "subject", "body.html", "html", "body.txt", "text");
    private static final Pattern PATH =
        Pattern.compile("^(?:([a-z]{2,3})/)?([a-z-]+)/(subject\\.txt|body\\.html|body\\.txt)$");

    private MailTemplates() {
    }

    /**
     * Every template under {@link #LOCATION}, as Identity takes them: {@code type}, {@code language} when there is
     * one, {@code subject}, {@code html} and {@code text}. A file Identity would not understand stops the start, so
     * that a mistake is seen at once.
     */
    static List<Map<String, String>> load(ResourcePatternResolver resources) {
        Map<String, Map<String, String>> templates = new TreeMap<>();
        Resource[] found;
        try {
            found = resources.getResources(ResourcePatternResolver.CLASSPATH_ALL_URL_PREFIX + LOCATION + "**/*.*");
        } catch (IOException exception) {
            throw new IllegalStateException("The mail templates in " + LOCATION + " could not be read", exception);
        }
        for (Resource resource : found) {
            String path = relativePath(resource);
            if (path.substring(path.lastIndexOf('/') + 1).startsWith(".")) {
                continue;
            }
            Matcher matcher = PATH.matcher(path);
            if (!matcher.matches() || !MAILS.contains(matcher.group(2))) {
                throw new IllegalStateException("Unknown file " + LOCATION + path + ": a mail template is a folder named "
                    + String.join(", ", new TreeSet<>(MAILS)) + ", optionally inside a language folder such as"
                    + " es/, holding subject.txt, body.html and body.txt");
            }
            String language = matcher.group(1);
            String key = (language == null ? "" : language + "/") + matcher.group(2);
            Map<String, String> template = templates.computeIfAbsent(key, ignored -> {
                Map<String, String> created = new TreeMap<>();
                created.put("type", matcher.group(2));
                if (language != null) {
                    created.put("language", language);
                }
                return created;
            });
            String text = read(resource, path);
            template.put(PARTS.get(matcher.group(3)), "subject.txt".equals(matcher.group(3)) ? text.strip() : text);
        }
        List<Map<String, String>> complete = new ArrayList<>();
        templates.forEach((key, template) -> {
            for (String part : PARTS.values()) {
                if (!template.containsKey(part)) {
                    throw new IllegalStateException("The mail template " + LOCATION + key
                        + " needs subject.txt, body.html and body.txt");
                }
            }
            complete.add(Map.copyOf(template));
        });
        return List.copyOf(complete);
    }

    private static String relativePath(Resource resource) {
        try {
            String url = resource.getURL().toString();
            return url.substring(url.lastIndexOf(LOCATION) + LOCATION.length());
        } catch (IOException exception) {
            throw new IllegalStateException("A mail template in " + LOCATION + " could not be read", exception);
        }
    }

    private static String read(Resource resource, String path) {
        try (InputStream input = resource.getInputStream()) {
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new IllegalStateException("The mail template file " + LOCATION + path + " could not be read", exception);
        }
    }
}
