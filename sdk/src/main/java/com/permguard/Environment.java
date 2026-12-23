// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static com.permguard.Credential.CERT;
import static com.permguard.Credential.CHAIN;
import static com.permguard.Credential.JWT_FILE;
import static com.permguard.Credential.KEY;
import static com.permguard.Credential.SPIFFE_ID;
import static com.permguard.Credential.SPIFFE_SOCKET;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;

/**
 * The one credential an environment names, the {@code PERMGUARD_CREDENTIAL_*} variables a Host and the
 * CLI read for theirs ({@code req1-iam-community.md} SDKs): none, or more than one, is refused
 * {@code usage}, naming the variables.
 */
final class Environment {
    private Environment() {}

    static Credential credential(Map<String, String> env) {
        String cert = named(env, CERT);
        String key = named(env, KEY);
        String chain = named(env, CHAIN);
        String socket = named(env, SPIFFE_SOCKET);
        String spiffeId = named(env, SPIFFE_ID);
        String jwt = named(env, JWT_FILE);
        var found = new ArrayList<String>();
        if (cert != null || key != null || chain != null) found.add(CERT + " and " + KEY);
        if (socket != null || spiffeId != null) found.add(SPIFFE_SOCKET);
        if (jwt != null) found.add(JWT_FILE);
        if (found.isEmpty()) {
            throw Refusal.usage("the environment names no credential: " + CERT + " with " + KEY + " (and " + CHAIN
                    + "), " + SPIFFE_SOCKET + " (and " + SPIFFE_ID + "), or " + JWT_FILE
                    + "; SPIFFE_ENDPOINT_SOCKET alone is none");
        }
        if (found.size() > 1) {
            throw Refusal.usage("the environment names more than one credential, " + String.join(", ", found)
                    + ": a client proves itself with one");
        }
        if (jwt != null) return Credential.fromJwtFile(Path.of(jwt));
        if (socket != null || spiffeId != null) {
            if (socket == null) {
                throw Refusal.usage(SPIFFE_ID + " names an SVID of the Workload API " + SPIFFE_SOCKET
                        + " names, and it names none");
            }
            return spiffeId == null ? Credential.fromSpiffe(socket) : Credential.fromSpiffe(socket, spiffeId);
        }
        if (cert == null || key == null) {
            throw Refusal.usage("a certificate is named with its key: " + CERT + " and " + KEY);
        }
        return chain == null ? Credential.fromFiles(Path.of(cert), Path.of(key))
                : Credential.fromFiles(Path.of(cert), Path.of(key), Path.of(chain));
    }

    private static String named(Map<String, String> env, String name) {
        String value = env.get(name);
        return value == null || value.isBlank() ? null : value;
    }
}
