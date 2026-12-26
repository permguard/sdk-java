// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * The shared vectors of Permguard's contracts, {@code contracts/vectors/identifiers.json} and
 * {@code selectors.json} of the release PERMGUARD_CONTRACT names, copied under
 * {@code src/test/resources/vectors} and checked against it by {@code scripts/check-contract.sh}:
 * every accepted text reads as its parts and writes back unchanged, every refused one is refused
 * with its code, and with its reason for a Permguard ID, a prefix, a reference, a name or a SPIFFE ID;
 * every construction, of an identifier, a prefix or a reference, makes what the parser reads, every
 * generated name is read as written, and every selector covers exactly what the vectors say (SEC-048,
 * D-025).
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

    /** Every refused text of {@code section} is refused {@code invalid_argument} for the reason the vector names. */
    private static void refusedForTheirReason(JsonNode vectors, String section, Function<String, Object> parser) {
        JsonNode refused = vectors.get(section).get("refused");
        refusedAll(refused, parser);
        for (JsonNode entry : refused) {
            String input = entry.get("text").asText();
            var refusal = assertThrows(Refusal.class, () -> parser.apply(input));
            assertEquals(Refusal.INVALID_ARGUMENT, refusal.code(), input);
            assertEquals(entry.get("reason").asText(), refusal.reason().token(), input + ": " + entry.get("why"));
        }
    }

    private static String string(Object value) {
        return value == null ? null : value.toString();
    }

    private static List<String> strings(JsonNode list) {
        var strings = new ArrayList<String>();
        list.forEach(item -> strings.add(item.asText()));
        return strings;
    }

    @Test
    void everyKindAndObjectKindIsTheVectorsOwn() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        assertEquals(PermguardId.MAX_BYTES, vectors.get("max_bytes").asInt());
        var kinds = new ArrayList<String>();
        for (JsonNode entry : vectors.get("kinds")) {
            String name = entry.get("kind").asText();
            kinds.add(name);
            Kind kind = Kind.of(name);
            assertNotNull(kind, name);
            assertEquals(entry.get("naming").asText(), kind.naming().name().toLowerCase(), name);
            assertEquals(entry.get("port").isNull() ? null : entry.get("port").asInt(), kind.port(), name);
            assertEquals(entry.get("platform_only").asBoolean(), kind.platformOnly(), name);
        }
        assertEquals(kinds, Arrays.stream(Kind.values()).map(Kind::toString).toList());
        assertEquals(strings(vectors.get("object_kinds")),
                Arrays.stream(ObjectKind.values()).map(ObjectKind::toString).toList());
        assertEquals(strings(vectors.get("community_object_kinds")),
                Arrays.stream(ObjectKind.values()).filter(ObjectKind::servedByCommunity).map(ObjectKind::toString).toList());
    }

    @Test
    void namesReadInTheirFormAndWriteBackUnchanged() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        for (JsonNode entry : vectors.get("names").get("accepted")) {
            String input = entry.get("text").asText();
            var name = Name.parse(input);
            assertEquals(input, name.toString());
            assertEquals(entry.get("uuid").asBoolean(), name.isUuid(), input);
        }
        refusedForTheirReason(vectors, "names", Name::parse);
    }

    @Test
    void identifiersReadAsTheirPartsAndWriteBackUnchanged() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        for (JsonNode entry : vectors.get("identifiers").get("accepted")) {
            String input = entry.get("text").asText();
            var identifier = PermguardId.parse(input);
            assertEquals(input, identifier.toString());
            assertEquals(text(entry, "org"), identifier.org(), input);
            assertEquals(text(entry, "partition"), identifier.partition(), input);
            assertEquals(text(entry, "region"), identifier.region(), input);
            assertEquals(text(entry, "tenant"), string(identifier.tenant()), input);
            assertEquals(text(entry, "kind"), string(identifier.kind()), input);
            assertEquals(text(entry, "name"), string(identifier.name()), input);
            assertEquals(text(entry, "pool"), string(identifier.pool()), input);
            assertEquals(text(entry, "object_kind"), string(identifier.objectKind()), input);
            assertEquals(text(entry, "object_id"), string(identifier.objectId()), input);
            assertEquals(text(entry, "parent"), string(identifier.parent()), input);
            assertEquals(identifier, PermguardId.parse(input));
            // The SPIFFE ID, both ways.
            assertEquals(text(entry, "spiffe"), identifier.toSpiffe(), input);
            assertEquals(identifier, PermguardId.fromSpiffe(text(entry, "spiffe")), input);
        }
        refusedForTheirReason(vectors, "identifiers", PermguardId::parse);
    }

    @Test
    void spiffeIdsOfNoPermguardIdAreRefusedForTheirReason() throws Exception {
        refusedForTheirReason(vectors("identifiers.json"), "spiffe", PermguardId::fromSpiffe);
    }

    @Test
    void prefixesCoverWholeSegmentsOnly() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        for (JsonNode entry : vectors.get("prefixes").get("accepted")) {
            String input = entry.get("text").asText();
            var prefix = PermguardIdPrefix.parse(input);
            assertEquals(input, prefix.toString());
            assertEquals(text(entry, "org"), prefix.org(), input);
            assertEquals(text(entry, "partition"), prefix.partition(), input);
            assertEquals(strings(entry.get("segments")), prefix.segments(), input);
            // The accessors read the segments at their fixed positions, absent where the prefix stops before them.
            var segments = strings(entry.get("segments"));
            String kind = segments.size() > 2 ? segments.get(2) : null;
            boolean pool = "identity-pool".equals(kind);
            assertEquals(segments.size() > 0 ? segments.get(0) : null, prefix.region(), input);
            assertEquals(segments.size() > 1 ? segments.get(1) : null, string(prefix.tenant()), input);
            assertEquals(kind, string(prefix.kind()), input);
            assertEquals(pool && segments.size() > 3 ? segments.get(3) : null, string(prefix.pool()), input);
            assertEquals(pool && segments.size() > 4 ? segments.get(4) : null, string(prefix.objectKind()), input);
            for (JsonNode covered : entry.get("covers")) {
                assertTrue(prefix.covers(PermguardId.parse(covered.asText())), input + " covers " + covered);
            }
            for (JsonNode other : entry.get("covers_not")) {
                assertFalse(prefix.covers(PermguardId.parse(other.asText())), input + " covers not " + other);
            }
        }
        refusedForTheirReason(vectors, "prefixes", PermguardIdPrefix::parse);
    }

    @Test
    void referencesNameTheNativeProfileOnly() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        for (JsonNode entry : vectors.get("references").get("accepted")) {
            String input = entry.get("text").asText();
            var reference = Reference.parse(input);
            assertEquals(input, reference.toString());
            assertEquals(text(entry, "identifier"), reference.identifier().toString(), input);
            assertEquals(text(entry, "tenant"), string(reference.tenant()), input);
            assertEquals(text(entry, "zone"), reference.zone(), input);
            assertEquals(text(entry, "ledger"), reference.ledger(), input);
            assertEquals(text(entry, "ref"), reference.ref(), input);
            var built = Reference.of(reference.identifier(), reference.tenant(), reference.zone(), reference.ledger(),
                    reference.ref());
            assertEquals(input, built.toString(), input);
            assertEquals(reference, built, input);
        }
        refusedForTheirReason(vectors, "references", Reference::parse);
    }

    /** What a constructor makes of its parts is what the parser reads, and it refuses what the parser refuses. */
    @Test
    void constructorsMakeWhatTheParserReads() throws Exception {
        JsonNode construction = vectors("identifiers.json").get("construction");
        JsonNode at = construction.get("scope");
        var scope = new Scope(at.get("org").asText(), at.get("partition").asText(), at.get("region").asText());
        assertFalse(construction.get("accepted").isEmpty());
        for (JsonNode entry : construction.get("accepted")) {
            var made = construct(scope, entry);
            assertEquals(entry.get("text").asText(), made.toString(), entry.toString());
            assertEquals(PermguardId.parse(entry.get("text").asText()), made, entry.toString());
        }
        assertFalse(construction.get("refused").isEmpty());
        for (JsonNode entry : construction.get("refused")) {
            var refusal = assertThrows(Refusal.class, () -> construct(scope, entry), entry.toString());
            assertEquals(entry.get("code").asText(), refusal.code(), entry.toString());
            assertEquals(entry.get("reason").asText(), refusal.reason().token(), entry.toString());
        }
    }

    /** What the constructor a construction vector names makes of its parts, each read by its own parser. */
    private static PermguardId construct(Scope scope, JsonNode entry) {
        Tenant tenant = Tenant.parse(entry.has("tenant") ? entry.get("tenant").asText() : "platform");
        return switch (entry.get("constructor").asText()) {
            case "singleton" -> PermguardId.singleton(scope, Kind.of(entry.get("kind").asText()));
            case "instance" -> PermguardId.instance(scope, tenant, Kind.of(entry.get("kind").asText()),
                    Name.parse(entry.get("name").asText()));
            case "identity_pool" -> PermguardId.identityPool(scope, tenant, Name.parse(entry.get("pool").asText()));
            case "pool_object" -> PermguardId.poolObject(scope, tenant, Name.parse(entry.get("pool").asText()),
                    ObjectKind.of(entry.get("object_kind").asText()), Name.parse(entry.get("id").asText()));
            default -> throw new AssertionError(entry + " names no constructor");
        };
    }

    /** What a prefix constructor makes of its parts is exactly the vectors' text, and it refuses what the crate refuses. */
    @Test
    void prefixConstructorsWriteTheVectorsText() throws Exception {
        JsonNode construction = vectors("identifiers.json").get("prefix_construction");
        JsonNode at = construction.get("scope");
        var scope = new Scope(at.get("org").asText(), at.get("partition").asText(), at.get("region").asText());
        assertFalse(construction.get("accepted").isEmpty());
        for (JsonNode entry : construction.get("accepted")) {
            var made = constructPrefix(scope, entry);
            assertEquals(entry.get("text").asText(), made.toString(), entry.toString());
            assertEquals(PermguardIdPrefix.parse(entry.get("text").asText()), made, entry.toString());
            assertEquals(scope.region(), made.region(), entry.toString());
            assertEquals(entry.has("tenant") ? entry.get("tenant").asText() : null, string(made.tenant()));
            assertEquals(entry.has("kind") ? entry.get("kind").asText()
                    : entry.has("pool") ? "identity-pool" : null, string(made.kind()), entry.toString());
            assertEquals(entry.has("pool") ? entry.get("pool").asText() : null, string(made.pool()));
            assertEquals(entry.has("object_kind") ? entry.get("object_kind").asText() : null,
                    string(made.objectKind()));
        }
        assertFalse(construction.get("refused").isEmpty());
        for (JsonNode entry : construction.get("refused")) {
            var refusal = assertThrows(Refusal.class, () -> constructPrefix(scope, entry), entry.toString());
            assertEquals(entry.get("code").asText(), refusal.code(), entry.toString());
            assertEquals("validation", refusal.errorClass(), entry.toString());
            assertEquals(entry.get("reason").asText(), refusal.reason().token(), entry.toString());
        }
    }

    /** What the prefix constructor a vector names makes of its parts, each read by its own parser. */
    private static PermguardIdPrefix constructPrefix(Scope scope, JsonNode entry) {
        Tenant tenant = entry.has("tenant") ? Tenant.parse(entry.get("tenant").asText()) : null;
        return switch (entry.get("constructor").asText()) {
            case "for_scope" -> PermguardIdPrefix.forScope(scope);
            case "for_tenant" -> PermguardIdPrefix.forTenant(scope, tenant);
            case "for_instances" -> PermguardIdPrefix.forInstances(scope, tenant, Kind.of(entry.get("kind").asText()));
            case "for_pool" -> PermguardIdPrefix.forPool(scope, tenant, Name.parse(entry.get("pool").asText()));
            case "for_pool_objects" -> PermguardIdPrefix.forPoolObjects(scope, tenant,
                    Name.parse(entry.get("pool").asText()), ObjectKind.of(entry.get("object_kind").asText()));
            default -> throw new AssertionError(entry + " names no prefix constructor");
        };
    }

    /**
     * The SDK generates no name, a server does (D-020): every name {@code Name::generate_v7} makes is read
     * as a UUID v7 and written back as it is.
     */
    @Test
    void generatedNamesAreReadAsWritten() throws Exception {
        JsonNode generated = vectors("identifiers.json").get("uuid_v7");
        assertFalse(generated.isEmpty());
        for (JsonNode entry : generated) {
            String input = entry.get("text").asText();
            var name = Name.parse(input);
            assertEquals(input, name.toString());
            assertTrue(name.isUuid(), input);
        }
    }

    /** A reference built from parts reads each part back as given: a part holding {@code /} or {@code @} is refused. */
    @Test
    void referencesBuiltFromPartsKeepEachPart() {
        var billing = PermguardId.parse("permguard://acme.com/global/eu-west-1/platform/control-plane/billing");
        assertEquals("permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform"
                        + "/profile/native/zones/delivery/ledgers/release-pipeline@main",
                Reference.of(billing, Tenant.PLATFORM, "delivery", "release-pipeline", "main").toString());
        assertEquals("permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/1048293746102938",
                Reference.of(billing, Tenant.parse("1048293746102938")).toString());
        var cases = Map.of(
                "a ledger without its zone", (Runnable) () -> Reference.of(billing, Tenant.PLATFORM, null, "orphan"),
                "a ref without a ledger", () -> Reference.of(billing, Tenant.PLATFORM, "delivery", null, "main"),
                "a zone that names a ledger",
                () -> Reference.of(billing, Tenant.PLATFORM, "delivery/ledgers/release-pipeline"),
                "a ledger that names a ref",
                () -> Reference.of(billing, Tenant.PLATFORM, "delivery", "release-pipeline@main"),
                "a zone on an identity pool", () -> Reference.of(PermguardId.parse(
                        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default"), Tenant.PLATFORM, "d"));
        cases.forEach((why, build) -> {
            var refusal = assertThrows(Refusal.class, build::run, why);
            assertEquals(Refusal.INVALID_ARGUMENT, refusal.code(), why);
        });
        // Each part is a valid name, so the text written from them is a valid reference: only reading each
        // part back refuses a zone that carries a ledger and a ledger that carries a ref.
        assertEquals(Reason.CATALOG_NAME, assertThrows(Refusal.class,
                () -> Reference.of(billing, Tenant.PLATFORM, "delivery/ledgers/release-pipeline")).reason());
        assertEquals(Reason.CATALOG_NAME, assertThrows(Refusal.class,
                () -> Reference.of(billing, Tenant.PLATFORM, "delivery", "release-pipeline@main")).reason());
    }

    /** Each form is its own: a text accepted as one of identifier, prefix and reference is refused as the others. */
    @Test
    void eachFormIsRefusedWhereAnotherIsExpected() throws Exception {
        JsonNode vectors = vectors("identifiers.json");
        Map<String, Function<String, Object>> parsers = Map.of(
                "identifiers", PermguardId::parse, "prefixes", PermguardIdPrefix::parse, "references", Reference::parse);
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
        String tenant = "plane/data/tenant/platform";
        String reference = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01/tenants/platform";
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
        assertFalse(Selector.parse("plane/data/tenant/" + "1048293746102938"
                + "/profile/native/*").covers(resource));
        var parsed = Reference.parse(reference + "/profile/native/zones/invoices");
        assertEquals("invoices", parsed.zone());
        assertNull(parsed.ledger());
        // Identifiers, `sub` and `aud` among them, carry no profile.
        try {
            PermguardId.parse("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01/profile/native");
            fail("an identifier carries no profile");
        } catch (Refusal refusal) {
            assertEquals(Refusal.INVALID_ARGUMENT, refusal.code());
        }
    }
}
