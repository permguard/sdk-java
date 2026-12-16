// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;
import java.util.Objects;

/**
 * What a client proves who it is with: one credential, never two. With every one but a given token
 * the SDK obtains the token itself at the Authority Plane the Platform Plane names, for the
 * {@code resource} the client is given, holds it and renews it before it ends.
 *
 * <table>
 *   <caption>Credentials</caption>
 *   <tr><th>Credential</th><th>Environment</th><th>Token</th></tr>
 *   <tr><td>{@link #fromSecretKeyFile access key}</td><td>{@code PERMGUARD_SECRET_KEY_FILE}</td>
 *       <td>a bearer, toward TLS listeners only</td></tr>
 *   <tr><td>{@link #fromFiles certificate}</td><td>{@code PERMGUARD_TLS_CERT_FILE}, {@code PERMGUARD_TLS_KEY_FILE}</td>
 *       <td>bound to its key: {@code cnf.x5t#S256} toward mTLS, {@code cnf.jkt} with a DPoP proof toward TLS</td></tr>
 *   <tr><td>{@link #fromSpiffe SPIFFE}</td><td>{@code SPIFFE_ENDPOINT_SOCKET}</td>
 *       <td>bound to the X.509-SVID's key, as a certificate's</td></tr>
 *   <tr><td>{@link #fromToken token}</td><td>none: given by the caller</td>
 *       <td>sent as given, never renewed: an access key's bearer, toward TLS listeners only</td></tr>
 * </table>
 *
 * <p>{@code toString} names the credential's files, never a secret or a token.
 */
public final class Credentials {
    /** The access key file {@code permguard authority keys create} wrote. */
    public static final String SECRET_KEY_FILE = "PERMGUARD_SECRET_KEY_FILE";
    /** The attestation's certificate, PEM, its chain after it. */
    public static final String TLS_CERT_FILE = "PERMGUARD_TLS_CERT_FILE";
    /** The attestation's private key, PEM, readable by its owner alone. */
    public static final String TLS_KEY_FILE = "PERMGUARD_TLS_KEY_FILE";
    /** The SPIFFE Workload API, as every SPIFFE library reads it. */
    public static final String SPIFFE_ENDPOINT_SOCKET = "SPIFFE_ENDPOINT_SOCKET";

    enum Kind { ACCESS_KEY, CERTIFICATE, SPIFFE, TOKEN }

    final Kind kind;
    final Path secretKeyFile;
    final Path certFile;
    final Path keyFile;
    final String socket;
    final String spiffeId;
    final String token;

    private Credentials(Kind kind, Path secretKeyFile, Path certFile, Path keyFile, String socket,
            String spiffeId, String token) {
        this.kind = kind;
        this.secretKeyFile = secretKeyFile;
        this.certFile = certFile;
        this.keyFile = keyFile;
        this.socket = socket;
        this.spiffeId = spiffeId;
        this.token = token;
    }

    /**
     * The one credential the environment names: {@value #SECRET_KEY_FILE}, {@value #TLS_CERT_FILE}
     * with {@value #TLS_KEY_FILE}, or {@value #SPIFFE_ENDPOINT_SOCKET}. None, two, or a certificate
     * without its key is refused {@code usage}.
     */
    public static Credentials fromEnv() {
        return fromEnv(System.getenv());
    }

    static Credentials fromEnv(Map<String, String> env) {
        String secret = named(env, SECRET_KEY_FILE);
        String cert = named(env, TLS_CERT_FILE);
        String key = named(env, TLS_KEY_FILE);
        String socket = named(env, SPIFFE_ENDPOINT_SOCKET);
        if ((cert == null) != (key == null)) {
            throw Refusal.usage("a certificate is named with its key: " + TLS_CERT_FILE + " and " + TLS_KEY_FILE);
        }
        var found = new ArrayList<String>();
        if (secret != null) found.add(SECRET_KEY_FILE);
        if (cert != null) found.add(TLS_CERT_FILE + " and " + TLS_KEY_FILE);
        if (socket != null) found.add(SPIFFE_ENDPOINT_SOCKET);
        if (found.isEmpty()) {
            throw Refusal.usage("the environment names no credential: " + SECRET_KEY_FILE + ", "
                    + TLS_CERT_FILE + " with " + TLS_KEY_FILE + ", or " + SPIFFE_ENDPOINT_SOCKET);
        }
        if (found.size() > 1) {
            throw Refusal.usage("the environment names more than one credential, " + String.join(", ", found)
                    + ": a client proves who it is with one");
        }
        if (secret != null) return fromSecretKeyFile(Path.of(secret));
        if (cert != null) return fromFiles(Path.of(cert), Path.of(key));
        return fromSpiffe(socket, null);
    }

    /**
     * A certificate attesting the client's identifier, its chain after it, and its private key, both
     * PEM: PKCS#8 for EC P-256, P-384, Ed25519 and RSA, PKCS#1 for RSA. Read again when they change.
     */
    public static Credentials fromFiles(Path cert, Path key) {
        Objects.requireNonNull(cert, "cert");
        Objects.requireNonNull(key, "key");
        return new Credentials(Kind.CERTIFICATE, null, cert, key, null, null, null);
    }

    /**
     * A service account's access key file, as {@code permguard authority keys create} writes it:
     * {@code access_key: pgak_…} and {@code secret_key: pgsk_…}. Read again when it changes.
     */
    public static Credentials fromSecretKeyFile(Path secretKeyFile) {
        Objects.requireNonNull(secretKeyFile, "secretKeyFile");
        return new Credentials(Kind.ACCESS_KEY, secretKeyFile, null, null, null, null, null);
    }

    /**
     * The X.509-SVID the SPIFFE Workload API at {@code socket} gives, {@code unix:///…} or
     * {@code tcp://host:port}: the one with {@code spiffeId}, or the only one when {@code spiffeId}
     * is {@code null}. Fetched again at half its validity.
     */
    public static Credentials fromSpiffe(String socket, String spiffeId) {
        Objects.requireNonNull(socket, "socket");
        if (spiffeId != null && !spiffeId.startsWith("spiffe://")) {
            throw Refusal.usage("a SPIFFE ID starts with spiffe://");
        }
        return new Credentials(Kind.SPIFFE, null, null, null, socket, spiffeId, null);
    }

    /**
     * A token obtained elsewhere, sent as {@code authorization: Bearer}, never renewed: only an
     * access key's token, toward a TLS listener.
     */
    public static Credentials fromToken(String token) {
        Objects.requireNonNull(token, "token");
        if (token.isEmpty() || !token.chars().allMatch(c -> c > 0x20 && c < 0x7f)) {
            throw Refusal.usage("a token is one printable word");
        }
        return new Credentials(Kind.TOKEN, null, null, null, null, null, token);
    }

    private static String named(Map<String, String> env, String name) {
        String value = env.get(name);
        return value == null || value.isBlank() ? null : value;
    }

    @Override
    public String toString() {
        return switch (kind) {
            case ACCESS_KEY -> "Credentials[access key file " + secretKeyFile + "]";
            case CERTIFICATE -> "Credentials[certificate " + certFile + ", key " + keyFile + "]";
            case SPIFFE -> "Credentials[SPIFFE " + socket + (spiffeId == null ? "" : ", " + spiffeId) + "]";
            case TOKEN -> "Credentials[a given token]";
        };
    }
}
