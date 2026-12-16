// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * The shared vectors of Permguard's contracts, {@code contracts/vectors/identifiers.json} and
 * {@code selectors.json} of the release PERMGUARD_CONTRACT names, copied under
 * {@code src/test/resources/vectors} and checked against it by {@code scripts/check-contract.sh}:
 * every accepted text reads as its parts and writes back unchanged, every refused one is refused
 * with its code, and every selector covers exactly what the vectors say (SEC-048).
 */
class VectorsTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    private static JsonNode vectors(String name) throws Exception {
        try (InputStream stream = VectorsTest.class.getResourceAsStream("/vectors/" + name)) {
            return JSON.readTree(stream);
        }
    }

    private static String text(JsonNode node, String field) {
        return node.get(field).isNull() ? null : node.get(field).asText();
    }

    private static void refusedAll(JsonNode refused, Function<String, Object> parser) {
        assertFalse(refused.isEmpty(), "the vectors refuse something");
        for (JsonNode entry : refused) {
            String input = entry.get("text").asText();
            var refusal = assertThrows(Refusal.class, () -> parser.apply(input), input + ": " + entry.get("why"));
            assertEquals(entry.get("code").asText(), refusal.code(), input);
            assertEquals("validation", refusal.errorClass(), input);
        }
    }

    @Test
    void identifiersReadAsTheirPartsAndWriteBackUnchanged() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        assertEquals(Identifier.MAX_BYTES, vectors.get("max_bytes").asInt());
        for (JsonNode kind : vectors.get("kinds")) {
            var naming = Identifier.KINDS.get(kind.get("kind").asText());
            assertEquals(kind.get("naming").asText().toUpperCase(), String.valueOf(naming), kind.toString());
        }
        assertEquals(vectors.get("kinds").size(), Identifier.KINDS.size());
        for (JsonNode entry : vectors.get("identifiers").get("accepted")) {
            String input = entry.get("text").asText();
            var identifier = Identifier.parse(input);
            assertEquals(input, identifier.toString());
            assertEquals(text(entry, "org"), identifier.org(), input);
            assertEquals(text(entry, "partition"), identifier.partition(), input);
            assertEquals(text(entry, "region"), identifier.region(), input);
            assertEquals(text(entry, "kind"), identifier.kind(), input);
            assertEquals(text(entry, "tenant"), identifier.tenant(), input);
            assertEquals(text(entry, "principal"), identifier.principal(), input);
            assertEquals(text(entry, "name"), identifier.name(), input);
        }
        refusedAll(vectors.get("identifiers").get("refused"), Identifier::parse);
    }

    @Test
    void prefixesCoverWholeSegmentsOnly() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        for (JsonNode entry : vectors.get("prefixes").get("accepted")) {
            String input = entry.get("text").asText();
            var prefix = Prefix.parse(input);
            assertEquals(input, prefix.toString());
            assertEquals(text(entry, "org"), prefix.org(), input);
            assertEquals(text(entry, "partition"), prefix.partition(), input);
            assertEquals(JSON.convertValue(entry.get("segments"), java.util.List.class), prefix.segments(), input);
            for (JsonNode covered : entry.get("covers")) {
                assertTrue(prefix.covers(Identifier.parse(covered.asText())), input + " covers " + covered);
            }
            for (JsonNode other : entry.get("covers_not")) {
                assertFalse(prefix.covers(Identifier.parse(other.asText())), input + " covers not " + other);
            }
        }
        refusedAll(vectors.get("prefixes").get("refused"), Prefix::parse);
    }

    @Test
    void referencesNameTheNativeProfileOnly() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        for (JsonNode entry : vectors.get("references").get("accepted")) {
            String input = entry.get("text").asText();
            var reference = Reference.parse(input);
            assertEquals(input, reference.toString());
            assertEquals(text(entry, "identifier"), reference.identifier().toString(), input);
            assertEquals(text(entry, "tenant"), reference.tenant(), input);
            assertEquals(text(entry, "zone"), reference.zone(), input);
            assertEquals(text(entry, "ledger"), reference.ledger(), input);
            assertEquals(text(entry, "ref"), reference.ref(), input);
        }
        refusedAll(vectors.get("references").get("refused"), Reference::parse);
    }

    /** Each form is its own: a text accepted as one of identifier, prefix and reference is refused as the others. */
    @Test
    void eachFormIsRefusedWhereAnotherIsExpected() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        Map<String, Function<String, Object>> parsers = Map.of(
                "identifiers", Identifier::parse, "prefixes", Prefix::parse, "references", Reference::parse);
        for (var section : parsers.keySet()) {
            for (JsonNode entry : vectors.get(section).get("accepted")) {
                for (var other : parsers.entrySet()) {
                    if (other.getKey().equals(section)) continue;
                    String input = entry.get("text").asText();
                    var refusal = assertThrows(Refusal.class, () -> other.getValue().apply(input),
                            input + " read as one of " + other.getKey());
                    assertEquals(Refusal.INVALID_ARGUMENT, refusal.code());
                }
            }
        }
    }

    @Test
    void resourcesReadAsTheirPartsAndWriteBackUnchanged() throws Exception {
        JsonNode vectors = vectors("selectors.json");
        for (JsonNode entry : vectors.get("resources").get("accepted")) {
            String input = entry.get("text").asText();
            var resource = Resource.parse(input);
            assertEquals(input, resource.toString());
            assertEquals(entry.get("type").asText().toUpperCase(), resource.type().name(), input);
            assertEquals(text(entry, "plane"), resource.plane(), input);
            assertEquals(text(entry, "tenant"), resource.tenant(), input);
            assertEquals(text(entry, "zone"), resource.zone(), input);
            assertEquals(text(entry, "ledger"), resource.ledger(), input);
        }
        refusedAll(vectors.get("resources").get("refused"), Resource::parse);
    }

    @Test
    void selectorsCoverExactlyWhatTheVectorsSay() throws Exception {
        JsonNode vectors = vectors("selectors.json");
        for (JsonNode entry : vectors.get("selectors").get("accepted")) {
            String input = entry.get("text").asText();
            var selector = Selector.parse(input);
            assertEquals(input, selector.toString());
            assertEquals(entry.get("form").asText().toUpperCase(), selector.form().name(), input);
            assertEquals(text(entry, "plane"), selector.plane(), input);
            assertEquals(text(entry, "tenant"), selector.tenant(), input);
            assertEquals(text(entry, "zone"), selector.zone(), input);
            assertEquals(text(entry, "ledger"), selector.ledger(), input);
            for (JsonNode covered : entry.get("covers")) {
                assertTrue(selector.covers(Resource.parse(covered.asText())), input + " covers " + covered);
            }
            for (JsonNode other : entry.get("covers_not")) {
                assertFalse(selector.covers(Resource.parse(other.asText())), input + " covers not " + other);
            }
        }
        refusedAll(vectors.get("selectors").get("refused"), Selector::parse);
    }

    /**
     * SEC-048: a Control or Data Plane resource has one canonical form, under {@code profile/native};
     * another profile, none where a zone follows, or {@code profile/*} is refused in a selector, a
     * reference and a resource, never read as native.
     */
    @Test
    void sec_048_profile_other_than_native_is_refused() {
        String zone = "0198f2aa-0000-7000-8000-000000000010";
        String tenant = "plane/data/tenant/application";
        String reference = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01/tenants/application";
        for (String profile : new String[] {"/profile/iam", "/profile/*", "/profile/Native", ""}) {
            assertEquals(Refusal.INVALID_ARGUMENT,
                    assertThrows(Refusal.class, () -> Resource.parse(tenant + profile + "/zone/" + zone)).code());
            assertEquals(Refusal.INVALID_SELECTOR,
                    assertThrows(Refusal.class, () -> Selector.parse(tenant + profile + "/zone/" + zone + "/*")).code());
            assertEquals(Refusal.INVALID_ARGUMENT,
                    assertThrows(Refusal.class, () -> Reference.parse(reference + profile + "/zones/invoices")).code());
        }
        assertEquals(Refusal.INVALID_SELECTOR, assertThrows(Refusal.class, () -> Selector.parse(tenant + "/profile/*")).code());
        var resource = Resource.parse(tenant + "/profile/native/zone/" + zone);
        assertEquals(zone, resource.zone());
        assertEquals(tenant + "/profile/native/zone/" + zone, resource.toString());
        assertTrue(Selector.parse(tenant + "/profile/native/*").covers(resource));
        assertFalse(Selector.parse("plane/data/tenant/" + "0198f2aa-0000-7000-8000-000000000099"
                + "/profile/native/*").covers(resource));
        var parsed = Reference.parse(reference + "/profile/native/zones/invoices");
        assertEquals("invoices", parsed.zone());
        assertNull(parsed.ledger());
        // Identifiers, `sub` and `aud` among them, carry no profile.
        try {
            Identifier.parse("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01/profile/native");
            fail("an identifier carries no profile");
        } catch (Refusal refusal) {
            assertEquals(Refusal.INVALID_ARGUMENT, refusal.code());
        }
    }
}
