package com.velode.identity.connector;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.json.JsonParseException;

class IdentityClientJsonTest {

    @Test
    void should_ReadANullFieldAsAbsent_when_IdentityWritesIt() {
        Map<String, Object> parsed = IdentityClient.parse(
            "{\"turnstileSiteKey\":null,\"turnstileAction\": null ,\"providers\":[],\"passkeys\":true}");

        assertThat(parsed).doesNotContainKeys("turnstileSiteKey", "turnstileAction").containsKeys("providers", "passkeys");
    }

    @Test
    void should_KeepTheWordNull_when_ItIsATextOrInsideOne() {
        Map<String, Object> parsed = IdentityClient.parse(
            "{\"name\":\"null\",\"note\":\"say \\\"null\\\", null\",\"path\":\"C:\\null\",\"absent\":null}");

        assertThat(parsed).containsEntry("name", "null").containsEntry("note", "say \"null\", null")
            .containsEntry("path", "C:\null").doesNotContainKey("absent");
    }

    @Test
    void should_DropNullsAtAnyDepth_when_TheyAreInsideListsAndObjects() {
        Map<String, Object> parsed = IdentityClient.parse(
            "{\"keys\":[null,{\"id\":\"a\",\"lastUsedAt\":null},\"x\"],\"nested\":{\"inner\":null,\"kept\":\"y\"}}");

        assertThat(parsed.get("keys")).isEqualTo(List.of(Map.of("id", "a"), "x"));
        assertThat(parsed.get("nested")).isEqualTo(Map.of("kept", "y"));
    }

    @Test
    void should_ReadEveryObjectOfAList_when_ItsElementsAreSeparatedBySpaces() {
        Map<String, Object> parsed = IdentityClient.parse(
            "{\"users\": [ {\"email\": \"a@x.test\"}, {\"email\": \"b@x.test\", \"verified\": true} ,\n"
                + "  {\"email\": \"c@x.test\"} ]}");

        assertThat(parsed.get("users")).isEqualTo(List.of(
            Map.of("email", "a@x.test"), Map.of("email", "b@x.test", "verified", true), Map.of("email", "c@x.test")));
    }

    @Test
    void should_RefuseText_when_ItIsNotAJsonObject() {
        assertThatThrownBy(() -> IdentityClient.parse("<html>Bad gateway</html>")).isInstanceOf(JsonParseException.class);
        assertThatThrownBy(() -> IdentityClient.parse("[1, 2]")).isInstanceOf(JsonParseException.class);
    }
}
