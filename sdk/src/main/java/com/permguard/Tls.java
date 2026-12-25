// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * The TLS of every connection the SDK opens. The server is trusted by its DNS name, under the
 * CA file the client is given or the JDK's trusted certificates; with a certificate the
 * client always offers it, and a listener that asks for it runs mTLS (the listener's
 * profile, learnt from the handshake, never from configuration).
 */
final class Tls {
    private static final String ALIAS = "credential";

    /** The profile of a listener, as its handshake shows it. */
    enum Listener {
        /** It asks no client certificate: tokens are {@code DPoP}, with a proof. */
        TLS,
        /** It asks a client certificate: tokens are bound to the certificate on the connection. */
        MTLS
    }

    private Tls() {}

    /** The platform's default trust: the JDK's trusted certificates. */
    static X509TrustManager defaultTrust() {
        return trust((KeyStore) null);
    }

    /**
     * Trust in the certificates of a PEM file, and no other. An authority that constrains URI names
     * is refused, naming the DNS form to use: a TLS client refuses every certificate with a URI SAN
     * under a URI subtree, so no Plane serving its credential could be reached.
     */
    static X509TrustManager trust(Path pem) {
        try {
            var store = KeyStore.getInstance(KeyStore.getDefaultType());
            store.load(null, null);
            int index = 0;
            for (X509Certificate certificate : Pem.certificates(Files.readAllBytes(pem))) {
                checkNoUriSubtree(pem, certificate);
                store.setCertificateEntry("trusted-" + index++, certificate);
            }
            if (index == 0) throw Refusal.usage("the CA file " + pem + " holds no certificate");
            return trust(store);
        } catch (IOException | GeneralSecurityException exception) {
            throw Refusal.usage("the CA file " + pem + " cannot be read: " + exception.getMessage());
        }
    }

    /** The OID of the name constraints extension. */
    private static final String NAME_CONSTRAINTS = "2.5.29.30";

    /**
     * Refuses a certificate whose name constraints state a URI subtree, permitted or excluded
     * ({@code req1-iam-community.md} Credentials, 1. Create the CA, as the server's own check): never
     * stripped, never skipped.
     */
    static void checkNoUriSubtree(Path file, X509Certificate certificate) {
        boolean constrainsUris;
        try {
            constrainsUris = constrainsUris(certificate.getExtensionValue(NAME_CONSTRAINTS));
        } catch (IllegalArgumentException malformed) {
            throw Refusal.usage("the CA file " + file + ": the name constraints of `"
                    + certificate.getSubjectX500Principal().getName() + "` do not read");
        }
        if (constrainsUris) {
            throw Refusal.usage("the CA file " + file + ": `" + certificate.getSubjectX500Principal().getName()
                    + "` constrains URI names, which TLS clients cannot verify: every certificate with a URI SAN"
                    + " under it is refused, so no Plane serving its credential could be reached; limit the CA"
                    + " with a DNS subtree, `nameConstraints=critical,permitted;DNS:<domain>`");
        }
    }

    /**
     * Whether the value of a name constraints extension, the DER OCTET STRING the JDK gives, holds a
     * {@code uniformResourceIdentifier} subtree: NameConstraints ::= SEQUENCE { permittedSubtrees [0]
     * GeneralSubtrees OPTIONAL, excludedSubtrees [1] GeneralSubtrees OPTIONAL }, each GeneralSubtree a
     * SEQUENCE whose first element, its base, is a GeneralName, a URI being its context tag 6.
     */
    static boolean constrainsUris(byte[] extension) {
        if (extension == null) return false;
        int[] octets = element(extension, 0, extension.length, 0x04);
        int[] constraints = element(extension, octets[1], octets[2], 0x30);
        for (int at = constraints[1]; at < constraints[2]; ) {
            int[] subtrees = element(extension, at, constraints[2], -1);
            if (subtrees[0] != 0xa0 && subtrees[0] != 0xa1) throw new IllegalArgumentException("not a subtree list");
            for (int next = subtrees[1]; next < subtrees[2]; ) {
                int[] subtree = element(extension, next, subtrees[2], 0x30);
                int[] base = element(extension, subtree[1], subtree[2], -1);
                if ((base[0] & 0xdf) == 0x86) return true;
                next = subtree[2];
            }
            at = subtrees[2];
        }
        return false;
    }

    /** The DER element at {@code at}, before {@code end}: its tag, where its content starts and ends. */
    private static int[] element(byte[] der, int at, int end, int expected) {
        if (at + 2 > end) throw new IllegalArgumentException("truncated");
        int tag = der[at] & 0xff;
        if ((tag & 0x1f) == 0x1f || (expected >= 0 && tag != expected)) throw new IllegalArgumentException("tag");
        int length = der[at + 1] & 0xff;
        int start = at + 2;
        if (length >= 0x80) {
            int count = length & 0x7f;
            if (count == 0 || count > 3 || start + count > end) throw new IllegalArgumentException("length");
            length = 0;
            for (int index = 0; index < count; index++) length = (length << 8) | (der[start++] & 0xff);
        }
        if (length > end - start) throw new IllegalArgumentException("truncated");
        return new int[] {tag, start, start + length};
    }

    private static X509TrustManager trust(KeyStore store) {
        try {
            var factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            factory.init(store);
            for (TrustManager manager : factory.getTrustManagers()) {
                if (manager instanceof X509TrustManager x509) return x509;
            }
            throw new IllegalStateException("no X.509 trust manager");
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("build the TLS trust", exception);
        }
    }

    /**
     * {@code trust}, and the server's certificate holding {@code identifier} as its one URI SAN
     * ({@code expect_identifier}): a decision then comes from that Plane, whatever answers at the
     * address.
     */
    static X509TrustManager expecting(X509TrustManager trust, String identifier) {
        return new ExpectingTrust(trust, identifier);
    }

    /** A context that trusts by {@code trust} and offers {@code shown}, when given, to a listener that asks. */
    static SSLContext context(X509TrustManager trust, Credential.Certificate shown, AtomicBoolean asked) {
        try {
            var context = SSLContext.getInstance("TLS");
            var keys = new Showing(shown, asked);
            context.init(new javax.net.ssl.KeyManager[] {keys}, new TrustManager[] {trust}, null);
            return context;
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("build the TLS context", exception);
        }
    }

    /**
     * An HTTP client of {@code context}, when given. It speaks HTTP/2, one connection per server
     * that a request and its DPoP nonce retry share, and connects to the server itself: no proxy
     * stands between the client and the listener whose profile, certificate and nonce the
     * connection carries.
     */
    static java.net.http.HttpClient http(SSLContext context) {
        var builder = java.net.http.HttpClient.newBuilder()
                .version(java.net.http.HttpClient.Version.HTTP_2)
                .proxy(java.net.http.HttpClient.Builder.NO_PROXY);
        if (context != null) builder.sslContext(context);
        return builder.build();
    }

    /** The key manager a context offers its certificate with. */
    static Showing keyManager(Credential.Certificate shown) {
        return new Showing(shown, new AtomicBoolean());
    }

    /**
     * The profile of the listener at {@code host}:{@code port}: one handshake, offering
     * {@code shown} when given, that tells whether the listener asks for a client certificate.
     */
    static Listener probe(String host, int port, X509TrustManager trust, Credential.Certificate shown,
            Duration timeout) {
        var asked = new AtomicBoolean();
        var context = context(trust, shown, asked);
        try (var socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), (int) timeout.toMillis());
            socket.setSoTimeout((int) timeout.toMillis());
            try (var tls = (SSLSocket) context.getSocketFactory().createSocket(socket, host, port, false)) {
                var parameters = tls.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                tls.setSSLParameters(parameters);
                tls.startHandshake();
            }
        } catch (IOException exception) {
            // A listener that asked and refused the handshake asked all the same: a credential
            // without a certificate offers none to a listener that requires one.
            if (!asked.get()) throw Refusal.connectFailed(exception);
        }
        return asked.get() ? Listener.MTLS : Listener.TLS;
    }

    /** Offers the certificate, when there is one, to a server that asks, and records that it asked. */
    static final class Showing extends X509ExtendedKeyManager {
        private final Credential.Certificate shown;
        private final AtomicBoolean asked;

        Showing(Credential.Certificate shown, AtomicBoolean asked) {
            this.shown = shown;
            this.asked = asked;
        }

        @Override
        public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
            asked.set(true);
            return shown == null ? null : ALIAS;
        }

        @Override
        public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
            asked.set(true);
            return shown == null ? null : ALIAS;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return shown != null && ALIAS.equals(alias) ? shown.chain().toArray(X509Certificate[]::new) : null;
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return shown != null && ALIAS.equals(alias) ? shown.key() : null;
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return shown == null ? null : new String[] {ALIAS};
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return null;
        }
    }

    /** A server whose certificate is not the identifier expected: reached, and not the Plane named. */
    static final class IdentityMismatch extends CertificateException {
        IdentityMismatch(String message) {
            super(message);
        }
    }

    /** Trusts as its delegate does, and only a server whose one URI SAN is the identifier expected. */
    private static final class ExpectingTrust extends X509ExtendedTrustManager {
        private final X509ExtendedTrustManager delegate;
        private final String identifier;

        ExpectingTrust(X509TrustManager delegate, String identifier) {
            if (!(delegate instanceof X509ExtendedTrustManager extended)) {
                throw new IllegalStateException("the JDK's trust manager checks the host name");
            }
            this.delegate = extended;
            this.identifier = Objects.requireNonNull(identifier);
        }

        private void expect(X509Certificate[] chain) throws CertificateException {
            var names = chain[0].getSubjectAlternativeNames();
            List<String> uris = names == null ? List.of() : names.stream()
                    .filter(name -> Objects.equals(name.get(0), 6))
                    .map(name -> (String) name.get(1))
                    .toList();
            if (!uris.equals(List.of(identifier))) {
                throw new IdentityMismatch("the server is not " + identifier
                        + ": its certificate names no such URI SAN");
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            delegate.checkServerTrusted(chain, authType, socket);
            expect(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            delegate.checkServerTrusted(chain, authType, engine);
            expect(chain);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            delegate.checkServerTrusted(chain, authType);
            expect(chain);
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            throw new CertificateException("a client never trusts a client");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            throw new CertificateException("a client never trusts a client");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("a client never trusts a client");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return delegate.getAcceptedIssuers();
        }
    }
}
