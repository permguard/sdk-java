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
 * source's CA through intermediates, the chain, in PEM files read again when any changes. The
 * certificate's one URI SAN is the identifier it proves; the key is read only when nobody but its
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
    }

    @Override
    public synchronized Certificate certificate() {
        String now = stamp(cert) + "|" + stamp(key) + "|" + (chain == null ? "" : stamp(chain));
        if (held == null || !now.equals(stamp)) {
            var certificates = new ArrayList<>(read(cert, "certificate"));
            if (certificates.isEmpty()) throw Refusal.usage("the credential's certificate " + cert + " holds none");
            if (chain != null) certificates.addAll(read(chain, "chain"));
            X509Certificate leaf = certificates.get(0);
            var read = proving(new Certificate(certificates,
                    Pem.privateKey(Secrets.read(key, "the private key"), leaf)), Identifier.SCHEME);
            proofKey = ProofKey.of(read.key(), leaf.getPublicKey());
            held = read;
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

    /** {@code certificate}, whose one URI SAN is an identifier of {@code scheme}: {@code permguard://} or {@code spiffe://}. */
    static Certificate proving(Certificate certificate, String scheme) {
        String uri = certificate.uri();
        if (!uri.startsWith(scheme)) {
            throw Refusal.usage("the credential's certificate holds exactly one URI SAN, a " + scheme + " identifier");
        }
        if (scheme.equals(Identifier.SCHEME)) Identifier.parse(uri);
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
