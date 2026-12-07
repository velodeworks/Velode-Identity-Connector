package com.velode.identity.connector;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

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
}
