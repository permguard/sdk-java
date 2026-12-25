// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * What a client proves itself with ({@code req1-iam-community.md} SDKs): one open abstraction the
 * client asks three questions, the same in every Permguard SDK. A package outside the SDK implements
 * it for a credential of its own, an Authority Plane of another product or a cloud, with no change to
 * the SDK.
 *
 * <table>
 *   <caption>The three questions</caption>
 *   <tr><th>Question</th><th>Answer</th></tr>
 *   <tr><td>{@link #certificate()}</td><td>the certificate to show on every TLS handshake, read each time it is
 *       asked, or {@code null}: a credential without one reaches TLS listeners only</td></tr>
 *   <tr><td>{@link #proofKey()}</td><td>the key DPoP proofs are signed with: a certificate's own key, or one
 *       the credential holds</td></tr>
 *   <tr><td>{@link #token(TokenRequest)}</td><td>a token for {@link TokenRequest#resource()}, bound as
 *       {@link TokenRequest#binding()} asks, obtained through {@link TokenRequest#endpoint()} or elsewhere</td></tr>
 * </table>
 *
 * <p>Built in, each named by what it is:
 *
 * <table>
 *   <caption>Built-in credentials</caption>
 *   <tr><th>Credential</th><th>In code</th><th>Environment</th></tr>
 *   <tr><td>certificate</td><td>{@link #fromFiles(Path, Path, Path)}</td>
 *       <td>{@value #CERT}, {@value #KEY}, {@value #CHAIN}</td></tr>
 *   <tr><td>SPIFFE</td><td>{@link #fromSpiffe()}, {@link #fromSpiffe(String)}, {@link #fromSpiffe(String, String)}</td>
 *       <td>{@value #SPIFFE_SOCKET}, {@value #SPIFFE_ID}</td></tr>
 *   <tr><td>JWT of an {@code oidc} source</td><td>{@link #fromJwtFile(Path)}, {@link #fromJwtProvider(Supplier)}</td>
 *       <td>{@value #JWT_FILE}</td></tr>
 *   <tr><td>token given</td><td>{@link #fromToken(String, ProofKey)}, {@link #fromToken(String, Certificate)}</td>
 *       <td>none: given by the caller</td></tr>
 * </table>
 *
 * <p>{@code toString} of a built-in names its files or socket, never a key, a JWT or a token.
 */
public interface Credential {
    /** The credential's certificate, PEM, its chain after it or not. */
    String CERT = "PERMGUARD_CREDENTIAL_CERT";
    /** The certificate's private key, PEM, readable by its owner alone. */
    String KEY = "PERMGUARD_CREDENTIAL_KEY";
    /** The intermediates between the certificate and its source's CA, PEM, when it chains through some. */
    String CHAIN = "PERMGUARD_CREDENTIAL_CHAIN";
    /** The SPIFFE Workload API the SVID is read from. */
    String SPIFFE_SOCKET = "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET";
    /** The SPIFFE ID of the SVID to take, when the Workload API gives more than one. */
    String SPIFFE_ID = "PERMGUARD_CREDENTIAL_SPIFFE_ID";
    /** A file holding one JWT of an {@code oidc} source, read again for each token, readable by its owner alone. */
    String JWT_FILE = "PERMGUARD_CREDENTIAL_JWT_FILE";
    /**
     * Where every SPIFFE library finds the Workload API: {@link #fromSpiffe()} reads it when it is given no
     * socket; alone it is no credential, and {@link #fromEnv()} never reads it.
     */
    String SPIFFE_ENDPOINT_SOCKET = "SPIFFE_ENDPOINT_SOCKET";

    /**
     * The certificate to show on the connection, with its key and chain, as it holds now; {@code null}
     * when the credential has none. Asked before every connection: a certificate that changed is a new
     * connection and a new token.
     */
    Certificate certificate();

    /**
     * The key the client signs DPoP proofs with, on every call toward a TLS listener and at the token
     * endpoint: the key {@code cnf.jkt} of a {@link TokenRequest.Binding#DPOP} token names.
     */
    ProofKey proofKey();

    /**
     * A token for {@code request.resource()}, bound as {@code request.binding()} asks. The client holds
     * it while a third of its lifetime is left, then asks again; it drops one a listener refused.
     */
    Token token(TokenRequest request);

    /**
     * A certificate with its private key, the certificate first in {@code chain} and the intermediates
     * up to its source's CA after it.
     */
    record Certificate(List<X509Certificate> chain, PrivateKey key) {
        public Certificate {
            chain = List.copyOf(Objects.requireNonNull(chain, "chain"));
            Objects.requireNonNull(key, "key");
            if (chain.isEmpty()) throw new IllegalArgumentException("a certificate's chain holds the certificate first");
        }

        /** The certificate shown, first in the chain. */
        public X509Certificate leaf() {
            return chain.get(0);
        }

        /** The SHA-256 of the certificate in DER, base64url: what {@code cnf.x5t#S256} names. */
        String x5t() {
            try {
                return ProofKey.b64(ProofKey.sha256(leaf().getEncoded()));
            } catch (CertificateEncodingException exception) {
                throw Refusal.usage("the credential's certificate does not encode: " + exception.getMessage());
            }
        }

        /** When the certificate ends, in seconds since the epoch: no token outlives it. */
        long notAfter() {
            return leaf().getNotAfter().getTime() / 1000;
        }

        long notBefore() {
            return leaf().getNotBefore().getTime() / 1000;
        }

        /**
         * Its {@code client_id} at the token endpoint: the Permguard ID its one {@code permguard://} URI SAN
         * names, or an X.509-SVID's SPIFFE ID, its one URI SAN; {@code null} for a certificate an external
         * PKI names by its own names, a URI or a DNS name its Identity Source's rules map, which is sent
         * without one ({@code req1-iam-community.md} An external PKI, 5. Exchange it for a token, step 4).
         * Refused {@code usage} when it names two Permguard IDs: a credential proves one.
         */
        String clientId() {
            var uris = new ArrayList<String>();
            try {
                var names = leaf().getSubjectAlternativeNames();
                if (names != null) {
                    for (List<?> name : names) {
                        if (Objects.equals(name.get(0), 6)) uris.add((String) name.get(1));
                    }
                }
            } catch (CertificateParsingException exception) {
                throw Refusal.usage("the credential's certificate does not read: " + exception.getMessage());
            }
            var named = uris.stream().filter(uri -> uri.startsWith(PermguardId.SCHEME)).toList();
            if (named.size() > 1) {
                throw Refusal.usage("the credential's certificate names " + named.size()
                        + " Permguard IDs as URI SANs: a credential proves one");
            }
            if (named.size() == 1) return named.get(0);
            if (uris.size() == 1 && uris.get(0).startsWith("spiffe://")) return uris.get(0);
            return null;
        }

        /** What a refusal names it by: its {@code client_id}, else its subject. */
        String named() {
            try {
                String clientId = clientId();
                if (clientId != null) return clientId;
            } catch (Refusal notOne) {
                // Named by its subject below.
            }
            return leaf().getSubjectX500Principal().getName();
        }

        /** Whether {@code other} is this certificate with this key. */
        boolean same(Certificate other) {
            return other != null && x5t().equals(other.x5t()) && Arrays.equals(key.getEncoded(), other.key.getEncoded());
        }

        @Override
        public String toString() {
            return "Certificate[" + leaf().getSubjectX500Principal().getName() + "]";
        }
    }

    /**
     * The one credential the environment names: {@value #CERT} with {@value #KEY}, and {@value #CHAIN}
     * when there are intermediates; {@value #SPIFFE_SOCKET}, and {@value #SPIFFE_ID} when it gives more
     * than one SVID; or {@value #JWT_FILE}. None, or more than one, is refused {@code usage}, naming the
     * variables; {@code SPIFFE_ENDPOINT_SOCKET} alone is no credential.
     */
    static Credential fromEnv() {
        return Environment.credential(System.getenv());
    }

    /**
     * A certificate and its private key, PEM, read now, so a missing or unreadable file is refused
     * {@code usage} here, and again when either changes.
     */
    static Credential fromFiles(Path cert, Path key) {
        return new CertificateFiles(cert, key, null);
    }

    /**
     * A certificate, its private key and the intermediates up to its source's CA, PEM, read now, so a
     * missing or unreadable file is refused {@code usage} here, and again when any changes; while what is
     * read holds no certificate and its key, as halfway through a replacement, the certificate held serves
     * until it expires. The certificate's one {@code permguard://} URI SAN, when it has one, is the
     * Permguard ID it proves; one an external PKI names by its own names has none, and its source's rules
     * map it; one naming two Permguard IDs is refused {@code usage}. Its key is PKCS#8 for
     * EC P-256, P-384, Ed25519 and RSA, PKCS#1 for RSA, readable by its owner alone.
     */
    static Credential fromFiles(Path cert, Path key, Path chain) {
        return new CertificateFiles(cert, key, Objects.requireNonNull(chain, "chain"));
    }

    /**
     * The one X.509-SVID the SPIFFE Workload API at {@value #SPIFFE_ENDPOINT_SOCKET} gives: the caller chose
     * SPIFFE, and the standard variable says where the Workload API is. Refused {@code usage} when it is not set.
     */
    static Credential fromSpiffe() {
        return fromSpiffe(null, null);
    }

    /**
     * The one X.509-SVID the SPIFFE Workload API at {@code socket}, {@code unix:///…} or {@code tcp://host:port},
     * gives; {@value #SPIFFE_ENDPOINT_SOCKET} when {@code socket} is {@code null}.
     */
    static Credential fromSpiffe(String socket) {
        return fromSpiffe(socket, null);
    }

    /**
     * The X.509-SVID of {@code spiffeId}, or the only one when it is {@code null}, the SPIFFE Workload API at
     * {@code socket} gives; {@value #SPIFFE_ENDPOINT_SOCKET} when {@code socket} is {@code null}, and refused
     * {@code usage} naming both when neither names one. Fetched again at half its validity.
     */
    static Credential fromSpiffe(String socket, String spiffeId) {
        return new WorkloadApi(WorkloadApi.socket(socket, System.getenv()), spiffeId, WorkloadApi.TIMEOUT);
    }

    /**
     * A file holding one JWT of an {@code oidc} source, read now, so a missing file, one others may read or
     * one that holds no JWT is refused {@code usage} here, and again for each token, as the agent of its
     * issuer keeps it fresh: presented at the token endpoint as a client assertion with a DPoP proof of a
     * key the credential makes in memory. It has no certificate: it reaches TLS listeners only.
     */
    static Credential fromJwtFile(Path path) {
        return JwtAssertion.file(path);
    }

    /** {@link #fromJwtFile(Path)} with the JWT {@code provider} returns, asked for each token. */
    static Credential fromJwtProvider(Supplier<String> provider) {
        return JwtAssertion.provider(provider);
    }

    /**
     * A {@code DPoP} token obtained elsewhere, with the {@link ProofKey} its {@code cnf.jkt} names: sent
     * with a proof of that key, toward TLS listeners, until it expires, never renewed. Where the key
     * comes from, a file, a key store, a vault or a hardware module, is the caller's:
     * {@link ProofKey#of(PrivateKey, java.security.PublicKey)} takes it in memory.
     */
    static Credential fromToken(String token, ProofKey key) {
        return GivenToken.dpop(token, key);
    }

    /**
     * A token obtained elsewhere bound to {@code certificate} by {@code cnf.x5t#S256}: sent beside the
     * certificate, toward listeners that ask for it (mTLS), until it expires, never renewed.
     */
    static Credential fromToken(String token, Certificate certificate) {
        return GivenToken.certificateBound(token, certificate);
    }
}
