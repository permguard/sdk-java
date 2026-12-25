// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * The built-in certificate credential: a certificate, its private key and, when it chains to its
 * source's CA through intermediates, the chain, in PEM files read when it is made, so a missing or
 * unreadable file is refused {@code usage} then, and again when any changes. While what is read holds
 * no certificate and its key, as halfway through a replacement, the certificate held serves until it
 * expires. The
 * certificate's one {@code permguard://} URI SAN, when it has one, is the Permguard ID it proves, a
 * certificate an external PKI names by its own names having none; the key is read only when nobody but its
 * owner reads it (SEC-015). Its token is exchanged at the token endpoint by the certificate itself
 * ({@code tls_client_auth}).
 */
final class CertificateFiles implements Credential {
    private final Path cert;
    private final Path key;
    private final Path chain;
    private String stamp;
    private Certificate held;
    private ProofKey proofKey;

    CertificateFiles(Path cert, Path key, Path chain) {
        this.cert = Objects.requireNonNull(cert, "cert");
        this.key = Objects.requireNonNull(key, "key");
        this.chain = chain;
        certificate();
    }

    @Override
    public synchronized Certificate certificate() {
        String now = stamp(cert) + "|" + stamp(key) + "|" + (chain == null ? "" : stamp(chain));
        if (held == null || !now.equals(stamp)) {
            Certificate read;
            try {
                var certificates = new ArrayList<>(read(cert, "certificate"));
                if (certificates.isEmpty()) throw Refusal.usage("the credential's certificate " + cert + " holds none");
                if (chain != null) certificates.addAll(read(chain, "chain"));
                X509Certificate leaf = certificates.get(0);
                read = proving(new Certificate(certificates,
                        Pem.privateKey(Secrets.read(key, "the private key"), leaf)));
            } catch (Refusal unusable) {
                // Files halfway through their replacement: the certificate held serves until it expires,
                // and they are read again on the next ask.
                if (held != null && held.notAfter() > System.currentTimeMillis() / 1000) return held;
                throw unusable;
            }
            if (!read.same(held)) {
                proofKey = ProofKey.of(read.key(), read.leaf().getPublicKey());
                held = read;
            }
            stamp = now;
        }
        return held;
    }

    @Override
    public synchronized ProofKey proofKey() {
        certificate();
        return proofKey;
    }

    @Override
    public Token token(TokenRequest request) {
        return request.endpoint().exchangeCertificate();
    }

    /**
     * {@code certificate}, naming at most one Permguard ID as a URI SAN, an identifier when it names one;
     * a certificate an external PKI names by its own names, which its source's rules map, names none.
     */
    static Certificate proving(Certificate certificate) {
        String clientId = certificate.clientId();
        if (clientId != null && clientId.startsWith(PermguardId.SCHEME)) PermguardId.parse(clientId);
        return certificate;
    }

    private static List<X509Certificate> read(Path file, String what) {
        try {
            return Pem.certificates(Files.readAllBytes(file));
        } catch (IOException exception) {
            throw Refusal.usage("the credential's " + what + " " + file + " cannot be read: " + exception.getMessage());
        }
    }

    private static String stamp(Path path) {
        try {
            var attributes = Files.readAttributes(path, BasicFileAttributes.class);
            return attributes.lastModifiedTime().toMillis() + ":" + attributes.size() + ":" + attributes.fileKey();
        } catch (IOException exception) {
            return "unreadable";
        }
    }

    @Override
    public String toString() {
        return "Credential[certificate " + cert + ", key " + key + (chain == null ? "" : ", chain " + chain) + "]";
    }
}
