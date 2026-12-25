// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.List;

/** The certificates and private keys a credential is read from: PEM files, or the DER a Workload API gives. */
final class Pem {
    private Pem() {}

    /** The certificates of a PEM or DER text, the certificate first. */
    static List<X509Certificate> certificates(byte[] encoded) {
        try {
            var factory = CertificateFactory.getInstance("X.509");
            var certificates = factory.generateCertificates(new ByteArrayInputStream(encoded));
            return certificates.stream().map(X509Certificate.class::cast).toList();
        } catch (CertificateException exception) {
            throw Refusal.usage("the credential's certificate does not read: " + exception.getMessage());
        }
    }

    /**
     * The private key of a PEM text: PKCS#8, or PKCS#1 for RSA, of the algorithm of {@code certified}'s
     * key. A SEC1 or an encrypted key is refused with what to do.
     */
    static PrivateKey privateKey(byte[] pem, X509Certificate certified) {
        String text = new String(pem, StandardCharsets.US_ASCII);
        if (text.contains("-----BEGIN EC PRIVATE KEY-----")) {
            throw Refusal.usage("the credential's key is SEC1: convert it to PKCS#8 with "
                    + "`openssl pkcs8 -topk8 -nocrypt -in <key> -out <key.pk8>`");
        }
        if (text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
            throw Refusal.usage("the credential's key is encrypted: give it as PKCS#8 without a passphrase, "
                    + "readable by its owner alone");
        }
        byte[] pkcs8;
        if (text.contains("-----BEGIN RSA PRIVATE KEY-----")) {
            pkcs8 = rsaPkcs8(pemBody(text, "RSA PRIVATE KEY"));
        } else if (text.contains("-----BEGIN PRIVATE KEY-----")) {
            pkcs8 = pemBody(text, "PRIVATE KEY");
        } else {
            throw Refusal.usage("the credential's key is not a PEM private key");
        }
        return privateKeyDer(pkcs8, certified);
    }

    /** The private key of a PKCS#8 DER, of the algorithm of {@code certified}'s key. */
    static PrivateKey privateKeyDer(byte[] pkcs8, X509Certificate certified) {
        String algorithm = switch (certified.getPublicKey().getAlgorithm()) {
            case "EC" -> "EC";
            case "RSA" -> "RSA";
            case "Ed25519", "EdDSA" -> "Ed25519";
            default -> throw Refusal.usage("the credential's key is none a proof is signed with (EC P-256, P-384, "
                    + "Ed25519 or RSA)");
        };
        try {
            return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (GeneralSecurityException exception) {
            throw Refusal.usage("the credential's key is not a " + algorithm + " key of its certificate: "
                    + exception.getMessage());
        }
    }

    private static byte[] pemBody(String text, String label) {
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        int from = text.indexOf(begin);
        int to = text.indexOf(end, from);
        if (from < 0 || to < 0) throw Refusal.usage("the credential's key is not a PEM " + label);
        try {
            return Base64.getMimeDecoder().decode(text.substring(from + begin.length(), to));
        } catch (IllegalArgumentException exception) {
            throw Refusal.usage("the credential's key is not base64 inside its PEM armour");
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
}
