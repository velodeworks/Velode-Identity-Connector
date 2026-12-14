package com.velode.identity.connector;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The mail templates the application brings in its resources, under {@code velode-identity/mail/{mail}/}: a
 * {@code subject.txt}, a {@code body.html} and a {@code body.txt} for each mail it shapes. Identity checks them and
 * fills their {@code {{variables}}}; a mail without a folder keeps the organization's default or Identity's own.
 */
final class MailTemplates {

    static final String FOLDER = "velode-identity/mail/";
    /** The mails Identity sends because of an application, by the name of their folder. */
    static final List<String> MAILS =
        List.of("application-login", "registration", "account-created", "authenticator-confirmation");

    private MailTemplates() {
    }

    /** Each mail with at least one of its files, as Identity takes it; a missing file is sent empty. */
    static List<Map<String, String>> read(ClassLoader loader) {
        List<Map<String, String>> templates = new ArrayList<>();
        for (String mail : MAILS) {
            String subject = file(loader, mail, "subject.txt");
            String html = file(loader, mail, "body.html");
            String text = file(loader, mail, "body.txt");
            if (subject == null && html == null && text == null) {
                continue;
            }
            Map<String, String> template = new LinkedHashMap<>();
            template.put("type", mail);
            // An editor ends the file with a line break; the subject is the line before it.
            template.put("subject", subject == null ? "" : subject.strip());
            template.put("html", html == null ? "" : html);
            template.put("text", text == null ? "" : text);
            templates.add(template);
        }
        return templates;
    }

    private static String file(ClassLoader loader, String mail, String name) {
        try (InputStream in = loader.getResourceAsStream(FOLDER + mail + "/" + name)) {
            return in == null ? null : new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException("Could not read " + FOLDER + mail + "/" + name, exception);
        }
    }
}
