// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The key a DPoP proof (RFC 9449) is signed with: a certificate's own key, checked to be the
 * certificate's, or a key a {@link Credential} holds, such as the one a JWT's tokens are bound to. {@code ES256} for EC P-256,
 * {@code ES384} for P-384, {@code EdDSA} for Ed25519, {@code PS256} for RSA. Its header and claims are
 * written in the members' order below, the specification's, so an Ed25519 proof is Permguard's DPoP
 * vectors' to the byte.
 *
 * <table>
 *   <caption>A proof</caption>
 *   <tr><th>Member</th><th>Value</th></tr>
 *   <tr><td>{@code typ}, {@code alg}, {@code jwk}</td><td>{@code dpop+jwt}, the key's, its public half</td></tr>
 *   <tr><td>{@code htm}, {@code htu}</td><td>the method, {@code POST} on gRPC; the URL called without query,
 *       on gRPC {@code https://<host>:<port>/<service>/<method>}</td></tr>
 *   <tr><td>{@code iat}, {@code jti}</td><td>now, and 128 random bits</td></tr>
 *   <tr><td>{@code nonce}</td><td>the one the listener gave, once it gave one</td></tr>
 *   <tr><td>{@code ath}</td><td>the SHA-256 of the access token beside it; none at the token endpoint</td></tr>
 * </table>
 */
public final class ProofKey {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] ED25519_SPKI_PREFIX = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    private final String alg;
    private final PrivateKey key;
    private final Map<String, String> jwk;
    private final String jkt;

    private ProofKey(String alg, PrivateKey key, Map<String, String> jwk) {
        this.alg = alg;
        this.key = key;
        this.jwk = jwk;
        this.jkt = thumbprint(jwk);
    }

    /**
     * The proof key of {@code key}, whose public half is {@code certified}: EC P-256 or P-384, Ed25519, or
     * RSA. A key that is not {@code certified}'s is refused {@code usage}.
     */
    public static ProofKey of(PrivateKey key, PublicKey certified) {
        var jwk = new LinkedHashMap<String, String>();
        String alg;
        if (certified instanceof ECPublicKey ec) {
            int bits = ec.getParams().getCurve().getField().getFieldSize();
            int size = (bits + 7) / 8;
            String crv = switch (bits) {
                case 256 -> "P-256";
                case 384 -> "P-384";
                default -> throw Refusal.usage("an EC proof key is P-256 or P-384, not a curve of " + bits + " bits");
            };
            alg = bits == 256 ? "ES256" : "ES384";
            jwk.put("kty", "EC");
            jwk.put("crv", crv);
            jwk.put("x", b64(unsigned(ec.getW().getAffineX(), size)));
            jwk.put("y", b64(unsigned(ec.getW().getAffineY(), size)));
        } else if (certified instanceof RSAPublicKey rsa) {
            alg = "PS256";
            jwk.put("kty", "RSA");
            jwk.put("n", b64(unsigned(rsa.getModulus(), 0)));
            jwk.put("e", b64(unsigned(rsa.getPublicExponent(), 0)));
        } else if (certified.getAlgorithm().equals("Ed25519") || certified.getAlgorithm().equals("EdDSA")) {
            byte[] spki = certified.getEncoded();
            if (spki.length != 44 || !Arrays.equals(Arrays.copyOf(spki, 12), ED25519_SPKI_PREFIX)) {
                throw Refusal.usage("an EdDSA proof key is Ed25519");
            }
            alg = "EdDSA";
            jwk.put("kty", "OKP");
            jwk.put("crv", "Ed25519");
            jwk.put("x", b64(Arrays.copyOfRange(spki, 12, 44)));
        } else {
            throw Refusal.usage("the key is none a proof is signed with (EC P-256, P-384, Ed25519 or RSA)");
        }
        var proof = new ProofKey(alg, key, jwk);
        if (!proof.matches(certified)) {
            throw Refusal.usage("the private key is not the key of its certificate");
        }
        return proof;
    }

    /** A new EC P-256 key, kept in memory alone: what a JWT's tokens are bound to. */
    public static ProofKey generate() {
        try {
            var generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
            var pair = generator.generateKeyPair();
            return of(pair.getPrivate(), pair.getPublic());
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("generate a DPoP key", exception);
        }
    }

    /** The algorithm its proofs name. */
    public String alg() { return alg; }

    /** The public JWK its proofs carry. */
    public Map<String, String> jwk() { return java.util.Collections.unmodifiableMap(jwk); }

    /** The RFC 7638 thumbprint of its public key: the {@code cnf.jkt} a token bound to it carries. */
    public String jkt() { return jkt; }

    /**
     * A proof for {@code htm} on {@code htu}, beside {@code accessToken} when there is one ({@code ath}),
     * with the {@code nonce} the server gave, when it gave one.
     */
    public String proof(String htm, String htu, String accessToken, String nonce) {
        byte[] jti = new byte[16];
        RANDOM.nextBytes(jti);
        return proof(htm, htu, accessToken, nonce, b64(jti), System.currentTimeMillis() / 1000);
    }

    /** {@link #proof(String, String, String, String)} with its {@code jti} and {@code iat} given: what the DPoP vectors fix. */
    String proof(String htm, String htu, String accessToken, String nonce, String jti, long iat) {
        var header = new LinkedHashMap<String, Object>();
        header.put("typ", "dpop+jwt");
        header.put("alg", alg);
        header.put("jwk", jwk);
        var claims = new LinkedHashMap<String, Object>();
        claims.put("jti", jti);
        claims.put("htm", htm);
        claims.put("htu", htu);
        claims.put("iat", iat);
        if (nonce != null) claims.put("nonce", nonce);
        if (accessToken != null) claims.put("ath", b64(sha256(accessToken.getBytes(StandardCharsets.US_ASCII))));
        try {
            String input = b64(JSON.writeValueAsBytes(header)) + "." + b64(JSON.writeValueAsBytes(claims));
            return input + "." + b64(sign(input.getBytes(StandardCharsets.US_ASCII)));
        } catch (java.io.IOException exception) {
            throw new IllegalStateException("encode a DPoP proof", exception);
        }
    }

    private byte[] sign(byte[] input) {
        try {
            Signature signature = signer();
            signature.initSign(key);
            signature.update(input);
            return signature.sign();
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("sign a DPoP proof", exception);
        }
    }

    private boolean matches(PublicKey certified) {
        try {
            byte[] probe = new byte[32];
            RANDOM.nextBytes(probe);
            byte[] signed = sign(probe);
            Signature verifier = signer();
            verifier.initVerify(certified);
            verifier.update(probe);
            return verifier.verify(signed);
        } catch (GeneralSecurityException | IllegalStateException exception) {
            return false;
        }
    }

    private Signature signer() throws GeneralSecurityException {
        return switch (alg) {
            case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
            case "ES384" -> Signature.getInstance("SHA384withECDSAinP1363Format");
            case "EdDSA" -> Signature.getInstance("Ed25519");
            default -> {
                var pss = Signature.getInstance("RSASSA-PSS");
                pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                yield pss;
            }
        };
    }

    /**
     * The RFC 7638 thumbprint of {@code jwk}: the SHA-256 of its required members, in lexicographic
     * order, without spaces; any other member is left out. A key of a type a proof never carries, a
     * symmetric key among them, has none.
     */
    static String thumbprint(Map<String, ?> jwk) {
        String[] members = switch (String.valueOf(jwk.get("kty"))) {
            case "EC" -> new String[] {"crv", "kty", "x", "y"};
            case "OKP" -> new String[] {"crv", "kty", "x"};
            case "RSA" -> new String[] {"e", "kty", "n"};
            default -> throw new IllegalArgumentException("a " + jwk.get("kty") + " key has no thumbprint a proof names");
        };
        var required = new LinkedHashMap<String, String>();
        for (String member : members) {
            if (!(jwk.get(member) instanceof String value)) {
                throw new IllegalArgumentException("the JWK has no " + member);
            }
            required.put(member, value);
        }
        try {
            return b64(sha256(JSON.writeValueAsBytes(required)));
        } catch (java.io.IOException exception) {
            throw new IllegalStateException("encode a JWK", exception);
        }
    }

    static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("SHA-256", exception);
        }
    }

    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** {@code value} big-endian without its sign byte, left-padded to {@code size} bytes when given. */
    private static byte[] unsigned(BigInteger value, int size) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) bytes = Arrays.copyOfRange(bytes, 1, bytes.length);
        if (size == 0 || bytes.length == size) return bytes;
        byte[] padded = new byte[size];
        System.arraycopy(bytes, 0, padded, size - bytes.length, bytes.length);
        return padded;
    }
}
