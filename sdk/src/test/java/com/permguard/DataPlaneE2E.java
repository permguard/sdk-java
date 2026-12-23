// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Against a real data plane: {@code scripts/e2e-server.sh} runs the Permguard PERMGUARD_CONTRACT
 * pins, its data plane on TLS over HTTP ({@code E2E_HTTPS}) and on mutual TLS over gRPC
 * ({@code E2E_GRPCS_MTLS}), serving a ledger {@code e2e/policies} that permits {@code User:alice} to
 * {@code read} (BUG-0077), and writes the variables below to its {@code e2e.env}. Its name keeps it
 * out of {@code mvn test}; run it with {@code mvn test -Dtest=DataPlaneE2E}.
 */
class DataPlaneE2E {
    private static Pdp.EvaluateRequest.Builder ask(String id) {
        return Pdp.EvaluateRequest.builder("e2e", "policies")
                .subject(new Pdp.Entity("User", id))
                .resource(new Pdp.Entity("Document", "d"))
                .action(new Pdp.Action("read"));
    }

    /**
     * Without a credential, as development grants {@code decision.evaluate} to every caller: a
     * permit with its decision evidence, a deny, a batch, a refusal, a request for a signed response,
     * and the discovery document (BUG-0077, BUG-0274).
     */
    @Test
    void againstARealDataPlane() throws Exception {
        var endpoint = System.getenv("E2E_HTTPS");
        assertNotNull(endpoint, "E2E_HTTPS and the rest of e2e.env name what scripts/e2e-server.sh started");
        overOneTransport(endpoint);
    }

    private static void overOneTransport(String endpoint) throws Exception {
        var options = Client.Options.builder().caFile(Path.of(System.getenv("E2E_CA"))).build();
        try (var client = new Client(endpoint, options)) {
            var permit = client.evaluate(ask("alice").build());
            assertTrue(permit.decision(), "alice reads");
            assertNotNull(permit.context().evidence(), "the decision's evidence");
            assertFalse(permit.context().evidence().status().isEmpty(), "the decision's evidence");
            assertFalse(client.evaluate(ask("bob").build()).decision(), "bob reads");

            var many = client.evaluateMany(ask("alice")
                    .evaluations(List.of(
                            Pdp.Evaluation.builder().subject(new Pdp.Entity("User", "alice")).build(),
                            Pdp.Evaluation.builder().subject(new Pdp.Entity("User", "bob")).build()))
                    .build());
            assertEquals(List.of(true, false),
                    many.evaluations().stream().map(Pdp.Decision::decision).toList(), "the batch");

            var missing = ask("alice").build();
            var unknown = new Pdp.EvaluateRequest("e2e", "nope", null, missing.subject(), missing.resource(),
                    missing.action(), null, null, null, null, null, null);
            assertEquals("ledger_not_served",
                    assertThrows(Refusal.class, () -> client.evaluate(unknown)).code());

            // The nonce reaches the plane: a signed response is addressed to an authenticated
            // caller, and this one presents no token, so the plane refuses rather than answer
            // unsigned. The attestation's mapping is the unit tests'.
            var signed = ask("alice").requestNonce("ZTJlLW5vbmNlLTE2LWJ5dGVz").build();
            assertEquals("unauthenticated", assertThrows(Refusal.class, () -> client.evaluate(signed)).code());
            // An empty nonce is a nonce too, on both transports: the plane refuses it as it refuses
            // any, never answering it unsigned (BUG-0355).
            var empty = ask("alice").requestNonce("").build();
            assertEquals("unauthenticated", assertThrows(Refusal.class, () -> client.evaluate(empty)).code());

            // The tenant beside the zone: `application`, the zone's own, decides as when left out;
            // another tenant holds no such zone, and this plane does not serve it.
            assertTrue(client.evaluate(ask("alice").tenant("application").build()).decision(),
                    "alice reads, the tenant named");
            var elsewhere = ask("alice").tenant("0198f2aa-0000-7000-8000-000000000077").build();
            assertEquals("ledger_not_served",
                    assertThrows(Refusal.class, () -> client.evaluate(elsewhere)).code());

            var configuration = client.getConfiguration();
            assertFalse(configuration.version().isEmpty(), "the version");
            assertFalse(configuration.stage().isEmpty(), "the stage");
            assertTrue(configuration.limits().getOrDefault("max_evaluations", 0L) > 0, "the limits");
            assertFalse(configuration.responseSigning().state().isEmpty(), "the response signing");
        }
    }

    private static Client.Options options(Credential credential) {
        return Client.Options.builder()
                .resource(System.getenv("E2E_RESOURCE"))
                .credential(credential)
                .platformEndpoint(System.getenv("E2E_PLATFORM"))
                .caFile(Path.of(System.getenv("E2E_CA")))
                .build();
    }

    /**
     * With a certificate as the credential: the SDK reads the Authority Plane at the Platform Plane,
     * asks its token toward the data plane's identifier and sends it as the listener's profile asks,
     * a DPoP-bound token with its proof on the TLS listener ({@code E2E_HTTPS}) and a
     * certificate-bound one beside the certificate on the mTLS listener ({@code E2E_GRPCS_MTLS}).
     * {@code E2E_CERT} is a person's, the development developer's; {@code E2E_WORKLOAD_CERT} is the
     * workload {@code …/tenants/application/workload/sdk}'s, whose identity admits the development CA's
     * Identity Source and holds {@code evaluator} on every data plane.
     */
    @Test
    void withACertificateOnTlsAndMutualTls() throws Exception {
        assertNotNull(System.getenv("E2E_PLATFORM"), "E2E_PLATFORM names the Platform Plane");
        var credentials = List.of(
                Credential.fromFiles(Path.of(System.getenv("E2E_CERT")), Path.of(System.getenv("E2E_KEY"))),
                Credential.fromFiles(Path.of(System.getenv("E2E_WORKLOAD_CERT")),
                        Path.of(System.getenv("E2E_WORKLOAD_KEY"))));
        for (var credential : credentials) {
            // E2E_GRPCS, a gRPC listener on TLS, when the server runs one.
            for (var variable : List.of("E2E_HTTPS", "E2E_GRPCS", "E2E_GRPCS_MTLS")) {
                if (System.getenv(variable) == null) continue;
                try (var client = new Client(System.getenv(variable), options(credential))) {
                    assertTrue(client.evaluate(ask("alice").build()).decision(), variable + ": alice reads");
                    assertFalse(client.evaluate(ask("bob").build()).decision(), variable + ": bob reads");
                    // An authenticated caller is answered signed.
                    var signed = client.evaluate(ask("alice").requestNonce("ZTJlLW5vbmNlLTE2LWJ5dGVz").build());
                    assertNotNull(signed.attestation(), variable + ": a signed answer");
                }
            }
        }
    }

    /**
     * A credential without a certificate, a JWT, reaches TLS listeners only: toward the mTLS listener it
     * is refused before anything is sent, {@code tls_client_certificate_required}, and no JWT is read.
     */
    @Test
    void aCredentialWithoutACertificateIsRefusedTowardMutualTls() throws Exception {
        var read = new java.util.concurrent.atomic.AtomicInteger();
        var credential = Credential.fromJwtProvider(() -> {
            read.incrementAndGet();
            return "e30.e30.c2ln";
        });
        try (var client = new Client(System.getenv("E2E_GRPCS_MTLS"), options(credential))) {
            assertEquals(Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED,
                    assertThrows(Refusal.class, () -> client.evaluate(ask("alice").build())).code());
        }
        assertEquals(0, read.get(), "no JWT read");
    }
}
