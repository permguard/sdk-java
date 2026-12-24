// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** A test authority: a CA, the servers' certificates for {@code localhost}, and workloads' credentials. */
final class Pki {
    final KeyPair caKeys;
    final X509Certificate ca;
    private long serial = 1;

    Pki() throws Exception {
        this(null);
    }

    /** A test authority whose CA states {@code constraints}, its name constraints, when given. */
    Pki(NameConstraints constraints) throws Exception {
        caKeys = keys("EC");
        var name = new X500Name("CN=test credential CA");
        var builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, new Date(System.currentTimeMillis() - 60_000),
                new Date(System.currentTimeMillis() + 86_400_000L), name, caKeys.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        if (constraints != null) builder.addExtension(Extension.nameConstraints, true, constraints);
        ca = new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(caKeys.getPrivate())));
    }

    /** A key pair: {@code EC} (P-256), {@code EC384}, {@code Ed25519} or {@code RSA}. */
    static KeyPair keys(String algorithm) throws Exception {
        var generator = KeyPairGenerator.getInstance(algorithm.startsWith("EC") ? "EC" : algorithm);
        switch (algorithm) {
            case "EC" -> generator.initialize(new ECGenParameterSpec("secp256r1"));
            case "EC384" -> generator.initialize(new ECGenParameterSpec("secp384r1"));
            case "RSA" -> generator.initialize(2048);
            default -> { }
        }
        return generator.generateKeyPair();
    }

    /** A certificate for {@code keys}, signed by the CA, with these DNS and URI SANs, valid for {@code seconds}. */
    X509Certificate issue(KeyPair keys, List<String> dns, List<String> uris, long seconds) throws Exception {
        var names = new ArrayList<GeneralName>();
        dns.forEach(name -> names.add(new GeneralName(GeneralName.dNSName, name)));
        uris.forEach(uri -> names.add(new GeneralName(GeneralName.uniformResourceIdentifier, uri)));
        long now = System.currentTimeMillis();
        var builder = new JcaX509v3CertificateBuilder(new X500Name("CN=test credential CA"),
                BigInteger.valueOf(++serial), new Date(now - 60_000), new Date(now + seconds * 1000),
                new X500Name("CN=workload"), keys.getPublic());
        builder.addExtension(Extension.subjectAlternativeName, false,
                new GeneralNames(names.toArray(GeneralName[]::new)));
        String algorithm = caKeys.getPrivate().getAlgorithm().equals("EC") ? "SHA256withECDSA" : "SHA256withRSA";
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder(algorithm).build(caKeys.getPrivate())));
    }

    /** A server's TLS for {@code localhost}, with {@code uris} as URI SANs too. */
    SSLContext server(List<String> uris) throws Exception {
        var context = SSLContext.getInstance("TLS");
        context.init(serverKeys(uris), trustManagers(), null);
        return context;
    }

    /** A server's key managers for {@code localhost}, with {@code uris} as URI SANs too. */
    javax.net.ssl.KeyManager[] serverKeys(List<String> uris) throws Exception {
        var keys = keys("EC");
        var certificate = issue(keys, List.of("localhost"), uris, 3600);
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setKeyEntry("server", keys.getPrivate(), new char[0], new X509Certificate[] {certificate, ca});
        var keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(store, new char[0]);
        return keyManagers.getKeyManagers();
    }

    /** Trust in the CA alone, for a server that checks client certificates. */
    javax.net.ssl.TrustManager[] trustManagers() throws Exception {
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("ca", ca);
        var factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(store);
        return factory.getTrustManagers();
    }

    /** The CA as a PEM file. */
    Path caFile(Path directory) throws Exception {
        Path file = directory.resolve("ca.pem");
        Files.writeString(file, pem(ca));
        return file;
    }

    /** A credential of {@code identifier}, written as a certificate file and an owner-only key file. */
    Path[] credential(Path directory, String name, String identifier, String algorithm, long seconds) throws Exception {
        return credential(directory, name, List.of(), List.of(identifier), algorithm, seconds);
    }

    /** The same, the certificate naming {@code dns} and {@code uris} as its SANs. */
    Path[] credential(Path directory, String name, List<String> dns, List<String> uris, String algorithm, long seconds)
            throws Exception {
        var keys = keys(algorithm);
        var certificate = issue(keys, dns, uris, seconds);
        Path cert = directory.resolve(name + ".pem");
        Path key = directory.resolve(name + ".key");
        Files.writeString(cert, pem(certificate) + pem(ca));
        Files.deleteIfExists(key);
        Files.createFile(key, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(key, pem(keys.getPrivate()));
        return new Path[] {cert, key};
    }

    static String pem(Object object) throws Exception {
        var text = new StringWriter();
        try (var writer = new JcaPEMWriter(text)) {
            if (object instanceof java.security.PrivateKey key) {
                writer.writeObject(new org.bouncycastle.util.io.pem.PemObject("PRIVATE KEY", key.getEncoded()));
            } else {
                writer.writeObject(object);
            }
        }
        return text.toString();
    }
}
