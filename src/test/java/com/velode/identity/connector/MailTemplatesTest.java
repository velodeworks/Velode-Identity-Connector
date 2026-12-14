package com.velode.identity.connector;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MailTemplatesTest {

    @TempDir
    Path classpath;

    @Test
    void should_ReadEachTemplateWithItsLanguage_when_ItIsInALanguageFolder() throws IOException {
        template("es/application-login", "  Tu código de acceso: {{code}}\n", "<p>{{code}}</p>\n", "Código: {{code}}\n");
        template("account-created", "Your account", "<a href=\"{{applicationUrl}}\">Open</a>", "{{applicationUrl}}");
        write("es/application-login/.DS_Store", "ignored");

        assertThat(load()).containsExactly(
            Map.of("type", "account-created", "subject", "Your account",
                "html", "<a href=\"{{applicationUrl}}\">Open</a>", "text", "{{applicationUrl}}"),
            Map.of("type", "application-login", "language", "es", "subject", "Tu código de acceso: {{code}}",
                "html", "<p>{{code}}</p>\n", "text", "Código: {{code}}\n"));
    }

    @Test
    void should_ReadNothing_when_TheApplicationBringsNoTemplates() {
        assertThat(load()).isEmpty();
    }

    @Test
    void should_StopTheStart_when_ATemplateIsIncompleteOrUnknown() throws IOException {
        write("en/registration/subject.txt", "Welcome");
        write("en/registration/body.html", "<p>{{code}}</p>");
        assertThatThrownBy(this::load).isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("en/registration").hasMessageContaining("body.txt");

        write("en/registration/body.txt", "{{code}}");
        write("en/password-reset/subject.txt", "Reset");
        assertThatThrownBy(this::load).isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("en/password-reset/subject.txt");
    }

    private List<Map<String, String>> load() {
        try (URLClassLoader loader = new URLClassLoader(new URL[] {classpath.toUri().toURL()}, null)) {
            return MailTemplates.load(new PathMatchingResourcePatternResolver(loader));
        } catch (IOException exception) {
            throw new IllegalStateException(exception);
        }
    }

    private void template(String folder, String subject, String html, String text) throws IOException {
        write(folder + "/subject.txt", subject);
        write(folder + "/body.html", html);
        write(folder + "/body.txt", text);
    }

    private void write(String path, String content) throws IOException {
        Path file = classpath.resolve(MailTemplates.LOCATION + path);
        Files.createDirectories(file.getParent());
        Files.writeString(file, content, StandardCharsets.UTF_8);
    }
}
