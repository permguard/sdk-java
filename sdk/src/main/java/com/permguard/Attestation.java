// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;

/**
 * One attestation as it holds now: a certificate with its chain and its private key, the identifier
 * its one URI SAN attests, the SHA-256 of the certificate a {@code cnf.x5t#S256} token names, its
 * {@code notAfter}, and the key a DPoP proof is signed with.
 */
final class Attestation {
    final X509Certificate[] chain;
    final PrivateKey key;
    /** The identifier the certificate's URI SAN names: a {@code permguard://} identifier, or an SVID's SPIFFE ID. */
    final String clientId;
    final String x5t;
    final long notBefore;
    final long notAfter;
    final ProofKey proofKey;

    private Attestation(X509Certificate[] chain, PrivateKey key, String clientId) {
        this.chain = chain;
        this.key = key;
        this.clientId = clientId;
        try {
            this.x5t = ProofKey.b64(ProofKey.sha256(chain[0].getEncoded()));
        } catch (java.security.cert.CertificateEncodingException exception) {
            throw Refusal.usage("the attestation's certificate does not encode: " + exception.getMessage());
        }
        this.notBefore = chain[0].getNotBefore().getTime() / 1000;
        this.notAfter = chain[0].getNotAfter().getTime() / 1000;
        this.proofKey = ProofKey.of(key, chain[0].getPublicKey());
    }

    /** The attestation of {@code chain} and {@code key}, the certificate's one URI SAN of {@code scheme}. */
    static Attestation of(X509Certificate[] chain, PrivateKey key, String scheme) {
        if (chain.length == 0) throw Refusal.usage("the attestation holds no certificate");
        var uris = new ArrayList<String>();
        try {
            var names = chain[0].getSubjectAlternativeNames();
            if (names != null) {
                for (List<?> name : names) {
                    if (Objects.equals(name.get(0), 6)) uris.add((String) name.get(1));
                }
            }
        } catch (CertificateParsingException exception) {
            throw Refusal.usage("the attestation's certificate does not read: " + exception.getMessage());
        }
        if (uris.size() != 1 || !uris.get(0).startsWith(scheme)) {
            throw Refusal.usage("an attestation's certificate holds exactly one URI SAN, a " + scheme + " identifier");
        }
        String clientId = uris.get(0);
        if (scheme.equals(Identifier.SCHEME)) Identifier.parse(clientId);
        return new Attestation(chain, key, clientId);
    }

    /** Whether this is the same certificate and key as {@code other}. */
    boolean same(Attestation other) {
        return other != null && x5t.equals(other.x5t) && Arrays.equals(key.getEncoded(), other.key.getEncoded());
    }

    /** The certificates of a PEM or DER text, the attestation first. */
    static X509Certificate[] certificates(byte[] encoded) {
        try {
            var factory = CertificateFactory.getInstance("X.509");
            var certificates = factory.generateCertificates(new ByteArrayInputStream(encoded));
            return certificates.stream().map(X509Certificate.class::cast).toArray(X509Certificate[]::new);
        } catch (CertificateException exception) {
            throw Refusal.usage("the attestation's certificate does not read: " + exception.getMessage());
        }
    }

    /**
     * The private key of a PEM text: PKCS#8, or PKCS#1 for RSA, of the algorithm of {@code certified}'s
     * key. A SEC1 or an encrypted key is refused with what to do.
     */
    static PrivateKey privateKey(byte[] pem, X509Certificate certified) {
        String text = new String(pem, StandardCharsets.US_ASCII);
        if (text.contains("-----BEGIN EC PRIVATE KEY-----")) {
            throw Refusal.usage("the attestation's key is SEC1: convert it to PKCS#8 with "
                    + "`openssl pkcs8 -topk8 -nocrypt -in <key> -out <key.pk8>`");
        }
        if (text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
            throw Refusal.usage("the attestation's key is encrypted: give it as PKCS#8 without a passphrase, "
                    + "readable by its owner alone");
        }
        byte[] pkcs8;
        if (text.contains("-----BEGIN RSA PRIVATE KEY-----")) {
            pkcs8 = rsaPkcs8(pemBody(text, "RSA PRIVATE KEY"));
        } else if (text.contains("-----BEGIN PRIVATE KEY-----")) {
            pkcs8 = pemBody(text, "PRIVATE KEY");
        } else {
            throw Refusal.usage("the attestation's key is not a PEM private key");
        }
        return privateKeyDer(pkcs8, certified);
    }

    /** The private key of a PKCS#8 DER, of the algorithm of {@code certified}'s key. */
    static PrivateKey privateKeyDer(byte[] pkcs8, X509Certificate certified) {
        String algorithm = switch (certified.getPublicKey().getAlgorithm()) {
            case "EC" -> "EC";
            case "RSA" -> "RSA";
            case "Ed25519", "EdDSA" -> "Ed25519";
            default -> throw Refusal.usage("the attestation's key is none a proof is signed with (EC P-256, P-384, "
                    + "Ed25519 or RSA)");
        };
        try {
            return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (GeneralSecurityException exception) {
            throw Refusal.usage("the attestation's key is not a " + algorithm + " key of its certificate: "
                    + exception.getMessage());
        }
    }

    private static byte[] pemBody(String text, String label) {
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        int from = text.indexOf(begin);
        int to = text.indexOf(end, from);
        if (from < 0 || to < 0) throw Refusal.usage("the attestation's key is not a PEM " + label);
        try {
            return Base64.getMimeDecoder().decode(text.substring(from + begin.length(), to));
        } catch (IllegalArgumentException exception) {
            throw Refusal.usage("the attestation's key is not base64 inside its PEM armour");
        }
    }

    /** A PKCS#1 RSA key wrapped as PKCS#8: version 0, rsaEncryption, the key as an octet string. */
    private static byte[] rsaPkcs8(byte[] pkcs1) {
        byte[] version = {0x02, 0x01, 0x00};
        byte[] algorithm = {0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d,
            0x01, 0x01, 0x01, 0x05, 0x00};
        var body = new ByteArrayOutputStream();
        body.writeBytes(version);
        body.writeBytes(algorithm);
        body.writeBytes(der(0x04, pkcs1));
        return der(0x30, body.toByteArray());
    }

    private static byte[] der(int tag, byte[] content) {
        var out = new ByteArrayOutputStream();
        out.write(tag);
        int length = content.length;
        if (length < 0x80) {
            out.write(length);
        } else {
            byte[] bytes = java.math.BigInteger.valueOf(length).toByteArray();
            int start = bytes[0] == 0 ? 1 : 0;
            out.write(0x80 | (bytes.length - start));
            out.write(bytes, start, bytes.length - start);
        }
        out.writeBytes(content);
        return out.toByteArray();
    }

    /** Where an attestation comes from, read again when it changes. */
    interface Source {
        /** The attestation as it holds now. */
        Attestation current();
    }

    /** A certificate and its key in two files, read again when either changes. */
    static final class FileSource implements Source {
        private final Path cert;
        private final Path key;
        private String stamp;
        private Attestation held;

        FileSource(Path cert, Path key) {
            this.cert = cert;
            this.key = key;
        }

        @Override
        public synchronized Attestation current() {
            String now = stamp(cert) + "|" + stamp(key);
            if (held == null || !now.equals(stamp)) {
                byte[] certificate;
                try {
                    certificate = Files.readAllBytes(cert);
                } catch (IOException exception) {
                    throw Refusal.usage("the attestation's certificate " + cert + " cannot be read: "
                            + exception.getMessage());
                }
                var chain = certificates(certificate);
                if (chain.length == 0) throw Refusal.usage("the attestation's certificate " + cert + " holds none");
                var privateKey = privateKey(Secrets.read(key, "the attestation's key"), chain[0]);
                held = of(chain, privateKey, Identifier.SCHEME);
                stamp = now;
            }
            return held;
        }

        private static String stamp(Path path) {
            try {
                var attributes = Files.readAttributes(path, java.nio.file.attribute.BasicFileAttributes.class);
                return attributes.lastModifiedTime().toMillis() + ":" + attributes.size() + ":" + attributes.fileKey();
            } catch (IOException exception) {
                return "unreadable";
            }
        }
    }
}
