// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The registry of stable codes, {@code contracts/codes.json} of the Permguard PERMGUARD_CONTRACT
 * names, copied under {@code src/test/resources/contracts} and checked against it by
 * {@code scripts/check-contract.sh}: every code the SDK refuses with is the registry's, with its
 * class where the registry gives one.
 */
class CodesTest {
    @Test
    void theSdksCodesAreTheRegistrys() throws Exception {
        JsonNode registry;
        try (InputStream stream = CodesTest.class.getResourceAsStream("/contracts/codes.json")) {
            registry = new ObjectMapper().readTree(stream);
        }
        Map<String, String> classes = new HashMap<>();
        registry.get("codes").forEach(entry -> classes.put(entry.get("code").asText(),
                entry.hasNonNull("class") ? entry.get("class").asText() : null));
        Map<String, String> held = new HashMap<>();
        held.put(Refusal.TIMEOUT, Refusal.UNAVAILABLE);
        held.put(Refusal.CONNECT_FAILED, Refusal.UNAVAILABLE);
        held.put(Refusal.MALFORMED_RESPONSE, Refusal.UNAVAILABLE);
        held.put(Refusal.IDENTITY_MISMATCH, Refusal.CONFLICT);
        held.put(Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED, "validation");
        held.put(Refusal.USAGE, "validation");
        held.put(Refusal.INVALID_ARGUMENT, "validation");
        held.put(Refusal.INVALID_SELECTOR, "validation");
        held.put(Refusal.UNAUTHENTICATED, null);
        held.put(Refusal.USE_DPOP_NONCE, null);
        held.put(Refusal.INVALID_DPOP_PROOF, null);
        held.forEach((code, errorClass) -> {
            assertTrue(classes.containsKey(code), code + " is a code of the registry");
            assertEquals(errorClass, classes.get(code), code);
        });
    }
}
