// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

/**
 * Permguard's DPoP vectors, {@code contracts/vectors/dpop.json} of the commit PERMGUARD_CONTRACT names,
 * copied under {@code src/test/resources/vectors} and checked against it by
 * {@code scripts/check-contract.sh}, run whole: the keys load as the client's proof keys with their
 * RFC 7638 thumbprints, every thumbprint, {@code ath} and {@code htu} is computed exactly, and for every
 * proof the client builds the proof of the same key, request, token, {@code jti}, {@code iat} and nonce.
 * An accepted proof's header and claims are the vector's and its signature verifies with the key's
 * public JWK; an Ed25519 proof is the vector's to the byte. A proof of an algorithm the client does
 * not sign, {@code RS256}, is asserted not produced: its RSA key signs {@code PS256}. A refused proof
 * differs from the client's at the member its check names, where the client decides that member;
 * {@code htu.compare} is the Planes' comparison, which the client never makes.
 */
class DpopVectorsTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final byte[] ED25519_SPKI_PREFIX = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};

    private static JsonNode vectors() throws Exception {
        try (InputStream stream = DpopVectorsTest.class.getResourceAsStream("/vectors/dpop.json")) {
            return JSON.readTree(stream);
        }
    }

    private static byte[] bytes(JsonNode jwk, String name) {
        return Base64.getUrlDecoder().decode(jwk.get(name).asText());
    }

    private static BigInteger number(JsonNode jwk, String name) {
        return new BigInteger(1, bytes(jwk, name));
    }

    private static ECParameterSpec curve(String crv) throws Exception {
        var parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec(crv.equals("P-256") ? "secp256r1" : "secp384r1"));
        return parameters.getParameterSpec(ECParameterSpec.class);
    }

    /** The public key of a public JWK. */
    private static PublicKey publicKey(JsonNode jwk) throws Exception {
        return switch (jwk.get("kty").asText()) {
            case "EC" -> KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(
                    new ECPoint(number(jwk, "x"), number(jwk, "y")), curve(jwk.get("crv").asText())));
            case "OKP" -> {
                byte[] spki = new byte[44];
                System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, 12);
                System.arraycopy(bytes(jwk, "x"), 0, spki, 12, 32);
                yield KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            }
            default -> KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(number(jwk, "n"), number(jwk, "e")));
        };
    }

    /** The private key of a private JWK. */
    private static PrivateKey privateKey(JsonNode jwk) throws Exception {
        return switch (jwk.get("kty").asText()) {
            case "EC" -> KeyFactory.getInstance("EC").generatePrivate(
                    new ECPrivateKeySpec(number(jwk, "d"), curve(jwk.get("crv").asText())));
            case "OKP" -> KeyFactory.getInstance("Ed25519").generatePrivate(
                    new EdECPrivateKeySpec(NamedParameterSpec.ED25519, bytes(jwk, "d")));
            default -> KeyFactory.getInstance("RSA").generatePrivate(new RSAPrivateCrtKeySpec(
                    number(jwk, "n"), number(jwk, "e"), number(jwk, "d"), number(jwk, "p"), number(jwk, "q"),
                    number(jwk, "dp"), number(jwk, "dq"), number(jwk, "qi")));
        };
    }

    /**
     * The vector key {@code entry} as the client's proof key: built as an attestation's, from its
     * private key and the public key it must match, its JWK the client's.
     */
    private static ProofKey proofKey(JsonNode entry) throws Exception {
        return ProofKey.of(privateKey(entry.get("private_jwk")), publicKey(entry.get("public_jwk")));
    }

    /** {@code proof}'s header and claims, its signature verified with {@code jwk}. */
    private static JsonNode[] verified(String proof, JsonNode jwk) throws Exception {
        String[] parts = proof.split("\\.");
        assertEquals(3, parts.length, proof);
        var header = JSON.readTree(Base64.getUrlDecoder().decode(parts[0]));
        var claims = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
        Signature verifier = switch (header.get("alg").asText()) {
            case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
            case "ES384" -> Signature.getInstance("SHA384withECDSAinP1363Format");
            case "EdDSA" -> Signature.getInstance("Ed25519");
            case "RS256" -> Signature.getInstance("SHA256withRSA");
            case "PS256" -> {
                var pss = Signature.getInstance("RSASSA-PSS");
                pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                yield pss;
            }
            default -> throw new AssertionError("no verifier for " + header.get("alg"));
        };
        verifier.initVerify(publicKey(jwk));
        verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        assertTrue(verifier.verify(Base64.getUrlDecoder().decode(parts[2])), "the proof verifies with its key: " + proof);
        return new JsonNode[] {header, claims};
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(JsonNode node) {
        return JSON.convertValue(node, Map.class);
    }

    /**
     * The URL the client calls for {@code path} at {@code publicUrl}: a gRPC method over
     * {@code grpcs://}, the token endpoint at the Authority Plane's address, any other path at the data
     * plane's HTTPS endpoint.
     */
    private static String urlOf(String publicUrl, String path) {
        if (path.startsWith("/permguard.")) {
            URI endpoint = URI.create(publicUrl.replaceFirst("^https://", "grpcs://").replaceAll("/+$", ""));
            HttpTransport.validateEndpoint(endpoint, "gRPC");
            return GrpcTransport.htu(endpoint, path.substring(1));
        }
        if (path.equals(Session.TOKEN_PATH)) {
            return Session.tokenUrl(URI.create(publicUrl));
        }
        URI endpoint = URI.create(publicUrl);
        HttpTransport.validateEndpoint(endpoint, "HTTP");
        return HttpTransport.url(HttpTransport.base(endpoint), path).toString();
    }

    @Test
    void dpopVectorsKeysLoadAsProofKeysWithTheirThumbprints() throws Exception {
        var vectors = vectors();
        assertEquals(1, vectors.get("version").asInt());
        var algorithms = new TreeMap<String, Integer>();
        for (JsonNode entry : vectors.get("keys")) {
            assertTrue(entry.get("test_key").asBoolean());
            var key = proofKey(entry);
            String name = entry.get("name").asText();
            assertEquals(entry.get("alg").asText(), key.alg(), name);
            assertEquals(map(entry.get("public_jwk")), key.jwk(), name);
            assertEquals(entry.get("thumbprint").asText(), key.jkt(), name);
            algorithms.merge(key.alg(), 1, Integer::sum);
        }
        assertEquals(Map.of("ES256", 1, "ES384", 1, "EdDSA", 1, "PS256", 1), algorithms);
    }

    @Test
    void dpopVectorsThumbprintsAthAndHtuAreComputedExactly() throws Exception {
        var vectors = vectors();
        assertEquals(7, vectors.get("thumbprints").size());
        int refused = 0;
        for (JsonNode entry : vectors.get("thumbprints")) {
            var jwk = map(entry.get("jwk"));
            if (entry.get("thumbprint").isNull()) {
                assertThrows(IllegalArgumentException.class, () -> ProofKey.thumbprint(jwk), entry.toString());
                refused++;
            } else {
                assertEquals(entry.get("thumbprint").asText(), ProofKey.thumbprint(jwk), entry.get("name").asText());
            }
        }
        assertEquals(1, refused);
        assertEquals(3, vectors.get("ath").size());
        for (JsonNode entry : vectors.get("ath")) {
            assertEquals(entry.get("ath").asText(), ProofKey.b64(ProofKey.sha256(
                    entry.get("access_token").asText().getBytes(StandardCharsets.US_ASCII))));
        }
        assertEquals(5, vectors.get("htu").get("url_of").size());
        for (JsonNode entry : vectors.get("htu").get("url_of")) {
            assertEquals(entry.get("htu").asText(),
                    urlOf(entry.get("public_url").asText(), entry.get("path").asText()), entry.toString());
        }
    }

    /**
     * The member of a proof a refusal's check names, as written; {@code null} for a check the builder
     * does not decide (the clock's {@code iat}, the replica's {@code jti} cache).
     */
    private static JsonNode checked(String check, JsonNode header, JsonNode claims) {
        return switch (check) {
            case "htm", "htu", "ath", "jti", "nonce" -> claims.path(check);
            case "typ", "alg", "jwk" -> header.path(check);
            case "nonce_type" -> claims.path("nonce");
            case "private_key" -> header.path("jwk");
            default -> null;
        };
    }

    @Test
    void dpopVectorsProofsAreTheOnesTheClientBuilds() throws Exception {
        var vectors = vectors();
        var keys = new HashMap<String, JsonNode>();
        vectors.get("keys").forEach(entry -> keys.put(entry.get("name").asText(), entry));
        long now = vectors.get("now").asLong();
        String nonce = vectors.get("nonce").asText();
        int accepted = 0;
        int refused = 0;
        int asserted = 0;
        int bytesEqual = 0;
        var byAlgorithm = new TreeMap<String, Integer>();
        var notProduced = new TreeMap<String, Integer>();
        for (JsonNode vector : vectors.get("proofs")) {
            String name = vector.get("name").asText();
            JsonNode entry = keys.get(vector.get("key").asText());
            JsonNode publicJwk = entry.get("public_jwk");
            String alg = vector.get("header").get("alg").asText();
            ProofKey key = proofKey(entry);
            JsonNode request = vector.get("request");
            String url = urlOf(vector.get("public_url").asText(), vector.get("path").asText());
            assertEquals(request.get("url").asText(), url, name);
            String token = vector.get("access_token").isNull() ? null : vector.get("access_token").asText();
            assertEquals(token != null, vector.get("plane").asText().equals("data-plane"), name);
            JsonNode claims = vector.get("claims");
            String jti = claims.has("jti") ? claims.get("jti").asText() : "a-jti-of-the-client";
            long iat = claims.path("iat").isIntegralNumber() ? claims.get("iat").asLong() : now;
            String built = key.proof(request.get("method").asText(), url, token, nonce, jti, iat);
            JsonNode[] decoded = verified(built, publicJwk);
            JsonNode header = decoded[0];
            JsonNode written = decoded[1];
            assertEquals("dpop+jwt", header.get("typ").asText(), name);
            assertEquals(publicJwk, header.get("jwk"), name);
            assertEquals(entry.get("thumbprint").asText(), ProofKey.thumbprint(map(header.get("jwk"))), name);
            assertEquals(request.get("method"), written.get("htm"), name);
            assertEquals(request.get("url"), written.get("htu"), name);
            assertEquals(nonce, written.get("nonce").asText(), name);
            assertEquals(token == null ? null : ProofKey.b64(ProofKey.sha256(token.getBytes(StandardCharsets.US_ASCII))),
                    written.has("ath") ? written.get("ath").asText() : null, name);
            JsonNode outcome = vector.get("outcomes").get(0);
            if (alg.equals("RS256")) {
                // An algorithm the client does not sign: given the same RSA key, it signs PS256, never
                // RS256, and its proof is otherwise the vector's.
                assertEquals("PS256", key.alg(), name);
                assertEquals("PS256", header.get("alg").asText(), name);
                assertNotEquals(vector.get("header"), header, name);
                var same = (ObjectNode) vector.get("header").deepCopy();
                same.put("alg", "PS256");
                assertEquals(same, header, name);
                assertEquals(claims, written, name);
                notProduced.merge(alg, 1, Integer::sum);
                continue;
            }
            if (outcome.get("accepted").asBoolean()) {
                accepted++;
                byAlgorithm.merge(alg, 1, Integer::sum);
                assertEquals(entry.get("thumbprint"), outcome.get("jkt"), name);
                if (!vector.get("jkt").isNull()) assertEquals(vector.get("jkt").asText(), key.jkt(), name);
                assertEquals(vector.get("header"), header, name);
                // The vector's own proof verifies with the key too, and decodes to its header.
                assertEquals(vector.get("header"), verified(vector.get("proof").asText(), publicJwk)[0], name);
                if (written.get("htu").equals(claims.get("htu"))) {
                    assertEquals(claims, written, name);
                    if (alg.equals("EdDSA")) {
                        assertEquals(vector.get("proof").asText(), built, name + ": the same bytes");
                        bytesEqual++;
                    }
                } else {
                    // A client that sent the query, the fragment or another case: the client sends the
                    // URL it calls, which the Planes compare the same.
                    var sent = (ObjectNode) claims.deepCopy();
                    sent.set("htu", request.get("url"));
                    assertEquals(sent, written, name);
                }
                // A replay: the client's next proof of the same request carries a new `jti`.
                if (vector.get("outcomes").size() > 1) {
                    assertEquals("jti_replayed", vector.get("outcomes").get(1).get("check").asText());
                    String again = key.proof(request.get("method").asText(), url, token, nonce);
                    String next = key.proof(request.get("method").asText(), url, token, nonce);
                    assertNotEquals(verified(again, publicJwk)[1].get("jti"), verified(next, publicJwk)[1].get("jti"));
                    asserted++;
                }
            } else {
                refused++;
                String check = outcome.get("check").asText();
                JsonNode member = checked(check, header, written);
                if (check.equals("signature")) {
                    // Signed with another key type's algorithm, or altered after signing: the client's
                    // proof is signed under its key's algorithm and verifies.
                    assertNotEquals("none", vector.get("header").get("alg").asText());
                    assertEquals(key.alg(), header.get("alg").asText(), name);
                    asserted++;
                } else if (check.equals("jkt")) {
                    // Proved with another key than the token's: the client proves the key it holds.
                    assertNotEquals(entry.get("thumbprint"), vector.get("jkt"), name);
                    assertEquals(entry.get("thumbprint").asText(), key.jkt());
                    asserted++;
                } else if (member != null) {
                    JsonNode theirs = checked(check, vector.get("header"), claims);
                    assertFalse(member.isMissingNode() || member.isNull(), name + ": the client writes " + check);
                    assertNotEquals(theirs, member, name + ": the client writes " + check + " otherwise");
                    if (check.equals("private_key")) assertNull(member.get("d"));
                    if (check.equals("nonce_type")) assertTrue(member.isTextual());
                    asserted++;
                } else if (check.equals("iat") && !claims.path("iat").isIntegralNumber()) {
                    // An `iat` that is not a number: the client writes the time as one.
                    assertTrue(written.get("iat").isIntegralNumber(), name);
                    asserted++;
                } else {
                    // An `iat` outside the window: the client's clock decides it, not the builder.
                    assertEquals("iat", check, name);
                }
            }
        }
        assertEquals(10, accepted);
        assertEquals(27, refused);
        assertEquals(2, bytesEqual);
        // The replay, and every refusal but the two of an `iat` outside the window.
        assertEquals(1 + 25, asserted);
        assertEquals(Map.of("EdDSA", 2, "ES256", 6, "ES384", 1, "PS256", 1), byAlgorithm);
        assertEquals(Map.of("RS256", 1), notProduced);
    }
}
