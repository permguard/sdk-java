// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard.example;

import com.permguard.Client;
import com.permguard.Credentials;
import com.permguard.Pdp;
import com.permguard.Refusal;
import java.nio.file.Path;

/**
 * Asks a data plane one question. {@code PERMGUARD_PDP_URL} names the data plane. With
 * {@code PERMGUARD_DATA_PLANE}, its identifier, the client signs in with the credential the
 * environment names ({@code PERMGUARD_TLS_CERT_FILE} and {@code PERMGUARD_TLS_KEY_FILE},
 * {@code PERMGUARD_SECRET_KEY_FILE} or {@code SPIFFE_ENDPOINT_SOCKET}) and obtains its token at the
 * Authority Plane {@code PERMGUARD_PLATFORM_ENDPOINT} names; {@code PERMGUARD_TLS_CA_FILE} names the
 * certificates the servers are trusted under, when they are not the platform's default ones.
 */
public final class Check {
    private Check() {}

    public static void main(String[] args) {
        var env = System.getenv();
        String endpoint = env.getOrDefault("PERMGUARD_PDP_URL", "grpc://localhost:7443");
        var options = Client.Options.builder();
        if (env.get("PERMGUARD_DATA_PLANE") != null) {
            options.resource(env.get("PERMGUARD_DATA_PLANE")).credentials(Credentials.fromEnv());
        }
        if (env.get("PERMGUARD_TLS_CA_FILE") != null) {
            options.trustedCertificates(Path.of(env.get("PERMGUARD_TLS_CA_FILE")));
        }
        try (var client = new Client(endpoint, options.build())) {
            var request = Pdp.EvaluateRequest.builder("acme", "main-ledger")
                    .subject(new Pdp.Entity("User", "alice"))
                    .resource(new Pdp.Entity("Document", "budget-2026"))
                    .action(new Pdp.Action("read"))
                    .requestId("example-1")
                    .build();
            var response = client.evaluate(request);
            System.out.println("permitted: " + response.decision());
        } catch (Refusal refusal) {
            System.err.printf(
                    "PDP refused the request: class=%s code=%s message=%s%n",
                    refusal.errorClass(), refusal.code(), refusal.getMessage());
            System.exit(1);
        }
    }
}
