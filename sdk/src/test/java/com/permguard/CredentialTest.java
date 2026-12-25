// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The credential of a client, end to end against stand-ins that check what the Planes check: the
 * token asked of the credential for the resource given, bound as the listener's profile asks, at the
 * Authority Plane the Platform Plane names for the built-ins, renewed, rotated, and refused when it is
 * not the one asked; each built-in credential, and an extension implementing the abstraction.
 */
class CredentialTest {
    private static final String ORDERS = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";
    private static final Pdp.EvaluateRequest ASK = Pdp.EvaluateRequest.builder("acme", "main").build();

    @TempDir
    Path directory;
    private Pki pki;
    private Path ca;

    @BeforeEach
    void authority() throws Exception {
        pki = new Pki();
        ca = pki.caFile(directory);
    }

    private Client.Options.Builder options(Fakes.Authority authority, Credential credential) {
        return Client.Options.builder()
                .resource(Fakes.RESOURCE)
                .credential(credential)
                .platformEndpoint(authority.url)
                .caFile(ca);
    }

    private Credential certificate(String name, long seconds) throws Exception {
        Path[] files = pki.credential(directory, name, ORDERS, "EC", seconds);
        return Credential.fromFiles(files[0], files[1]);
    }

    /** A request a credential is asked directly, with an endpoint that names no Platform Plane. */
    private static TokenRequest request(String resource, TokenRequest.Binding binding) {
        return new TokenRequest(resource, binding, new TokenEndpoint(null, null, java.time.Duration.ofSeconds(1),
                resource, binding, null, new java.util.concurrent.atomic.AtomicReference<>()));
    }

    /** A file holding {@code jwt}, readable by its owner alone. */
    private Path jwtFile(String jwt) throws Exception {
        Path file = directory.resolve("billing.jwt");
        Files.deleteIfExists(file);
        Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(file, jwt + "\n");
        return file;
    }

    /** A JWT of an issuer, its signature a placeholder: the Authority Plane checks it, never the client. */
    private static String issuerJwt(String jti) {
        return jwt("{\"alg\":\"ES256\",\"kid\":\"k1\"}", "{\"iss\":\"https://issuer.example\",\"sub\":\"pipeline/billing\","
                + "\"aud\":\"permguard\",\"jti\":\"" + jti + "\"}");
    }

    /** An access token for the resource, bound by {@code cnf} as given, expiring {@code seconds} from now. */
    private static String accessToken(String cnf, long seconds) {
        return jwt("{\"typ\":\"at+jwt\"}", "{\"aud\":\"" + Fakes.RESOURCE + "\",\"exp\":"
                + (System.currentTimeMillis() / 1000 + seconds) + ",\"cnf\":" + cnf + "}");
    }

    /** Token profiles: a certificate toward a TLS listener is a DPoP token, signed with a proof per call, nonce retried once. */
    @Test
    void aCertificateTowardTlsIsADpopTokenWithAProofOfItsKey() throws Exception {
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, certificate("orders", 3600)).build())) {
            assertTrue(client.evaluate(ASK).decision());
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(1, authority.asks.size(), "one token, held");
            var ask = authority.asks.get(0);
            assertEquals(Fakes.RESOURCE, ask.get("resource"));
            assertEquals(ORDERS, ask.get("client_id"));
            assertEquals("true", ask.get("dpop"));
            assertEquals("true", ask.get("certificate"), "the certificate goes to /token");
            assertEquals(1, authority.nonceRefusals.get(), "the token endpoint's nonce, signed once more");
            // The plane refused the first proof, without a nonce, then admitted it and the next call's.
            var seen = plane.checker.seen;
            assertEquals(3, seen.size());
            assertNull(seen.get(0).nonce());
            assertEquals("plane-nonce-1", seen.get(1).nonce());
            assertEquals("plane-nonce-1", seen.get(2).nonce());
            for (var call : seen) {
                assertEquals("DPoP", call.scheme());
                assertNull(call.peerX5t(), "no certificate where the listener asks none");
                assertEquals(Fakes.RESOURCE, call.claims().path("aud").asText());
            }
        }
    }

    /** Token profiles: a certificate toward an mTLS listener is a bearer bound to that certificate, shown on the connection. */
    @Test
    void aCertificateTowardMutualTlsIsBoundToTheCertificateOnTheConnection() throws Exception {
        try (var authority = new Fakes.Authority(pki); var http = new Fakes.HttpPlane(pki, true, List.of());
                var grpc = new Fakes.GrpcPlane(pki, true)) {
            var options = options(authority, certificate("orders", 3600)).build();
            for (var plane : List.of(http.endpoint, grpc.endpoint)) {
                try (var client = new Client(plane, options)) {
                    assertTrue(client.evaluate(ASK).decision(), plane);
                }
            }
            for (var checker : List.of(http.checker, grpc.checker)) {
                var call = checker.seen.get(0);
                assertEquals("Bearer", call.scheme());
                assertEquals(call.peerX5t(), call.claims().path("cnf").path("x5t#S256").asText());
            }
            assertTrue(authority.asks.stream().allMatch(ask -> ask.get("dpop").equals("false")), "no proof at /token");
        }
    }

    /** gRPC on TLS: the proof is `dpop` metadata, its htu the method's, and a `use_dpop_nonce` refusal is signed again once. */
    @Test
    void grpcSendsTheProofAsMetadataAndRetriesTheNonceOnce() throws Exception {
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.GrpcPlane(pki, false);
                var client = new Client(plane.endpoint, options(authority, certificate("orders", 3600)).build())) {
            assertTrue(client.evaluate(ASK).decision());
            var seen = plane.checker.seen;
            assertEquals(2, seen.size());
            assertEquals("DPoP", seen.get(0).scheme());
            assertNull(seen.get(0).nonce());
            assertEquals("plane-nonce-1", seen.get(1).nonce());
            // A replica's new nonce: the held one is refused, and the call signed again with the new one.
            plane.checker.nonce = "plane-nonce-2";
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(List.of("plane-nonce-1", "plane-nonce-2"),
                    seen.subList(2, 4).stream().map(Fakes.Seen::nonce).toList());
            // A second refusal is the answer, never a loop.
            plane.checker.refuseEveryProof = true;
            var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
            assertEquals(Refusal.USE_DPOP_NONCE, refusal.code());
            assertEquals(6, seen.size(), "one proof and one retry");
        }
    }

    /** A token that is not the one asked is never sent: another audience, issuer, type or confirmation. */
    @Test
    void aTokenThatIsNotTheOneAskedIsRefused() throws Exception {
        Map<String, java.util.function.Function<Map<String, Object>, Map<String, Object>>> tampers = Map.of(
                "aud", claims -> { claims.put("aud", "permguard://acme.com/global/eu-west-1/platform/data-plane/other"); return claims; },
                "iss", claims -> { claims.put("iss", "https://elsewhere"); return claims; },
                "cnf", claims -> { claims.put("cnf", Map.of("jkt", "another")); return claims; },
                "both", claims -> { claims.put("cnf", Map.of("jkt", "a", "x5t#S256", "b")); return claims; });
        for (var tamper : tampers.entrySet()) {
            try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                    var client = new Client(plane.endpoint, options(authority, certificate("orders", 3600)).build())) {
                authority.tamper = tamper.getValue();
                var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK), tamper.getKey());
                assertEquals(Refusal.UNAUTHENTICATED, refusal.code(), tamper.getKey());
                assertTrue(plane.checker.seen.isEmpty(), tamper.getKey() + ": nothing sent");
            }
        }
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, certificate("orders", 3600)).build())) {
            authority.tokenType = "Bearer";
            assertEquals(Refusal.UNAUTHENTICATED, assertThrows(Refusal.class, () -> client.evaluate(ASK)).code());
        }
    }

    /** Renewal: a third of the lifetime left, a new token; while the Authority Plane fails, the held one serves until it ends. */
    @Test
    void aTokenIsRenewedAheadAndTheHeldOneServesWhileTheAuthorityPlaneFails() throws Exception {
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, certificate("orders", 3600)).build())) {
            // Six seconds, renewed two ahead: four seconds on, in whole seconds four or five have
            // passed, so the token is due for renewal and still valid.
            authority.expiresIn = 6;
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(1, authority.asks.size());
            Thread.sleep(4_200);
            authority.down = true;
            for (int status : new int[] {500, 503}) {
                authority.downStatus = status;
                assertTrue(client.evaluate(ASK).decision(), status + ": renewal failed, the held token serves");
            }
            authority.down = false;
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(2, authority.asks.size(), "renewed once the Authority Plane answers");
        }
    }

    /** D-G6-3: a refusal of the Authority Plane drops the token held, which no longer serves while it is down. */
    @Test
    void aRefusalAtTheAuthorityPlaneDropsTheHeldToken() throws Exception {
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, certificate("orders", 3600)).build())) {
            authority.expiresIn = 9;
            assertTrue(client.evaluate(ASK).decision());
            int sent = plane.checker.seen.size();
            Thread.sleep(6_200);
            authority.refuse = true;
            var refused = assertThrows(Refusal.class, () -> client.evaluate(ASK));
            assertEquals("invalid_client", refused.code());
            assertEquals("authorization", refused.errorClass());
            assertEquals(sent, plane.checker.seen.size(), "the held token, still valid, is not sent");
            authority.refuse = false;
            authority.down = true;
            var down = assertThrows(Refusal.class, () -> client.evaluate(ASK), "the held token was dropped");
            assertEquals(Refusal.UNAVAILABLE, down.errorClass());
            assertEquals(sent, plane.checker.seen.size(), "nothing sent");
            assertEquals(1, authority.asks.size());
        }
    }

    /** SEC-020: a new certificate is a new token and a new connection that shows it. */
    @Test
    void sec_020_a_rotated_certificate_is_a_new_token_and_a_new_connection() throws Exception {
        try (var authority = new Fakes.Authority(pki); var tls = new Fakes.HttpPlane(pki, false, List.of());
                var mtls = new Fakes.HttpPlane(pki, true, List.of())) {
            Path[] files = pki.credential(directory, "orders", ORDERS, "EC", 3600);
            var credential = Credential.fromFiles(files[0], files[1]);
            try (var onTls = new Client(tls.endpoint, options(authority, credential).build());
                    var onMtls = new Client(mtls.endpoint, options(authority, credential).build())) {
                onTls.evaluate(ASK);
                onMtls.evaluate(ASK);
                pki.credential(directory, "orders", ORDERS, "EC", 7200);
                Files.setLastModifiedTime(files[0], java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 5_000));
                onTls.evaluate(ASK);
                onMtls.evaluate(ASK);
            }
            var tlsCalls = tls.checker.seen.stream().filter(call -> call.nonce() != null).toList();
            assertNotEquals(tlsCalls.get(0).proofJkt(), tlsCalls.get(tlsCalls.size() - 1).proofJkt(), "a new key, a new jkt");
            var mtlsCalls = mtls.checker.seen;
            assertNotEquals(mtlsCalls.get(0).peerX5t(), mtlsCalls.get(1).peerX5t(), "a new connection shows the new certificate");
            assertEquals(mtlsCalls.get(1).peerX5t(), mtlsCalls.get(1).claims().path("cnf").path("x5t#S256").asText());
        }
    }

    /** Run a Plane with its credential: an expired certificate gets no new token. */
    @Test
    void anExpiredCertificateGetsNoToken() throws Exception {
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, certificate("orders", -10)).build())) {
            var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
            assertEquals(Refusal.USAGE, refusal.code());
            assertEquals("validation", refusal.errorClass());
            assertTrue(refusal.getMessage().contains("the certificate of " + ORDERS + " expired at ")
                    && refusal.getMessage().endsWith(": no new token is asked with it; renew the certificate"),
                    refusal.getMessage());
            assertTrue(authority.asks.isEmpty());
        }
    }

    /** `expect_identifier`: the data plane is trusted only when its certificate's URI SAN is the resource. */
    @Test
    void expectIdentifierTrustsOnlyTheResource() throws Exception {
        try (var authority = new Fakes.Authority(pki);
                var right = new Fakes.HttpPlane(pki, false, List.of(Fakes.RESOURCE));
                var wrong = new Fakes.HttpPlane(pki, false, List.of("permguard://acme.com/global/eu-west-1/platform/data-plane/other"))) {
            var options = options(authority, certificate("orders", 3600)).expectIdentifier(true).build();
            try (var client = new Client(right.endpoint, options)) {
                assertTrue(client.evaluate(ASK).decision());
            }
            try (var client = new Client(wrong.endpoint, options)) {
                var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
                assertEquals(Refusal.IDENTITY_MISMATCH, refusal.code());
                assertEquals(Refusal.CONFLICT, refusal.errorClass());
            }
            assertTrue(wrong.checker.seen.isEmpty(), "nothing sent to another Plane");
        }
        // Over gRPC too: a data plane whose certificate names no URI SAN is not the resource.
        try (var authority = new Fakes.Authority(pki); var unnamed = new Fakes.GrpcPlane(pki, false)) {
            var options = options(authority, certificate("orders", 3600)).expectIdentifier(true).build();
            try (var client = new Client(unnamed.endpoint, options)) {
                var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
                assertEquals(Refusal.IDENTITY_MISMATCH, refusal.code());
                assertEquals(Refusal.CONFLICT, refusal.errorClass());
            }
            assertTrue(unnamed.checker.seen.isEmpty(), "nothing sent to another Plane");
        }
    }

    /**
     * The Platform Plane names the Authority Plane, read again every {@code platform.refresh}: a new address or
     * issuer of the one held is followed at once; another Authority Plane on a later read is another
     * installation, never followed; one refused, or a Platform Plane out of reach, leaves the one held in force.
     */
    @Test
    void thePlatformDocumentIsCheckedAndAnotherAuthorityPlaneIsNeverFollowed() throws Exception {
        try (var authority = new Fakes.Authority(pki)) {
            var platform = new Platform(java.net.URI.create(authority.url), Tls.trust(ca), java.time.Duration.ofSeconds(5),
                    java.time.Duration.ZERO);
            assertEquals(Fakes.AUTHORITY, platform.document().authority().toString());
            authority.issuer = authority.url + "/issuer";
            assertEquals(authority.url + "/issuer", platform.document().issuer(), "a new issuer of the same one, followed");
            authority.authority = "permguard://acme.com/global/eu-west-1/platform/audit-plane/default";
            assertEquals(Fakes.AUTHORITY, platform.document().authority().toString(), "a malformed document, not followed");
            authority.authority = "permguard://acme.com/global/us-east-1/platform/authority-plane";
            authority.issuer = authority.url + "/elsewhere";
            var held = platform.document();
            assertEquals(Fakes.AUTHORITY, held.authority().toString(),
                    "another Authority Plane: another installation, never followed");
            assertEquals(authority.url + "/issuer", held.issuer(), "nothing of the other one is taken");
            authority.authority = Fakes.AUTHORITY;
            authority.down = true;
            assertEquals(Fakes.AUTHORITY, platform.document().authority().toString(), "an unreachable one, the held serves");
            authority.down = false;
            authority.issuer = "";
            assertEquals(authority.url + "/issuer", platform.document().issuer(), "a document refused, the held serves");
            authority.issuer = authority.url;
            assertEquals(authority.url, platform.document().issuer());
        }
    }

    /**
     * SDKs: a refresh that names another Authority Plane is another installation, never followed: the token
     * is asked of the one held, and nothing, no certificate, assertion or token, is sent toward the other.
     */
    @Test
    void aRefreshNamingAnotherAuthorityPlaneSendsNothingTowardIt() throws Exception {
        try (var authority = new Fakes.Authority(pki); var other = new Fakes.Authority(pki)) {
            var platform = new Platform(java.net.URI.create(authority.url), Tls.trust(ca), java.time.Duration.ofSeconds(5),
                    java.time.Duration.ZERO);
            var endpoint = new TokenEndpoint(platform, Tls.trust(ca), java.time.Duration.ofSeconds(5), Fakes.RESOURCE,
                    TokenRequest.Binding.CERTIFICATE, certificate("orders", 3600),
                    new java.util.concurrent.atomic.AtomicReference<>());
            assertEquals(Token.Type.BEARER, endpoint.exchangeCertificate().type(), "a certificate-bound token");
            assertEquals(1, authority.asks.size(), "the token asked of the Authority Plane read first");
            authority.authority = "permguard://acme.com/global/us-east-1/platform/authority-plane";
            authority.authorityUrl = other.url;
            endpoint.exchangeCertificate();
            assertEquals(2, authority.asks.size(), "the token asked of the Authority Plane held");
            assertEquals(0, other.requests.get(), "nothing sent toward another installation's Authority Plane");
            assertTrue(other.asks.isEmpty());
        }
    }

    /**
     * SDKs, Platform Plane, Version: a client checks of the Platform Plane's document what the specification
     * asks a client, the same in every SDK: its {@code version}, 1, its {@code org} and {@code partition}, and
     * the Authority Plane's {@code identifier}, of that org and partition, {@code url}, an {@code https://}
     * address, and {@code issuer}. Every other member is a Host's, or unknown, and is ignored: the Platform
     * Plane's identifier, the Audit and Inventory Planes, the infrastructure's sources and the digest.
     */
    @Test
    void thePlatformDocumentIsCheckedAsTheSpecificationAsksAClient() {
        String partition = "\"org\":\"acme.com\",\"partition\":\"global\"";
        String identifier = "\"identifier\":\"" + Fakes.AUTHORITY + "\"";
        String address = "\"url\":\"https://ap.acme.com:8443\",\"issuer\":\"https://ap.acme.com:8443\"";
        String authority = identifier + "," + address;
        for (String document : List.of(
                "{\"version\":1," + partition + ",\"authority\":{" + authority + "}}",
                "{\"version\":1," + partition + ","
                        + "\"platform\":\"permguard://acme.org/0198f2aa-0000-7000-8000-000000000010/r/platform/audit-plane/default\","
                        + "\"infrastructure\":{\"sources\":\"none\"},"
                        + "\"authority\":{" + authority + ",\"history\":7},"
                        + "\"audit\":{\"identifier\":7,\"url\":\"http://audit\",\"history\":\"none\"},"
                        + "\"inventory\":[\"not\",\"a\",\"plane\"],"
                        + "\"digest\":\"sha256:not-the-digest\",\"a-later-member\":{\"any\":[1]}}")) {
            var read = Platform.parse(document.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            assertEquals("acme.com", read.org(), document);
            assertEquals("global", read.partition(), document);
            assertEquals(Fakes.AUTHORITY, read.authority().toString(), document);
            assertEquals("https://ap.acme.com:8443", read.url().toString(), document);
            assertEquals("https://ap.acme.com:8443", read.issuer(), document);
        }
        String other = "permguard://acme.com/0198f2aa-0000-7000-8000-000000000010/eu-west-1/platform/authority-plane";
        for (var refused : List.of(
                List.of("{" + partition + ",\"authority\":{" + authority + "}}", "not of version 1"),
                List.of("{\"version\":2," + partition + ",\"authority\":{" + authority + "}}", "not of version 1"),
                List.of("{\"version\":\"1\"," + partition + ",\"authority\":{" + authority + "}}", "not of version 1"),
                List.of("not json", "not JSON"),
                List.of("{\"version\":1,\"partition\":\"global\",\"authority\":{" + authority + "}}", "names no org"),
                List.of("{\"version\":1,\"org\":\"\",\"partition\":\"global\",\"authority\":{" + authority + "}}",
                        "names no org"),
                List.of("{\"version\":1,\"org\":\"acme.com\",\"authority\":{" + authority + "}}", "names no partition"),
                List.of("{\"version\":1,\"org\":\"acme.com\",\"partition\":7,\"authority\":{" + authority + "}}",
                        "names no partition"),
                List.of("{\"version\":1," + partition + "}", "it names no Authority Plane"),
                List.of("{\"version\":1," + partition + ",\"authority\":{" + address + "}}",
                        "names no Authority Plane's identifier"),
                List.of("{\"version\":1," + partition + ",\"authority\":{\"identifier\":\"not an identifier\"," + address
                        + "}}", "is not an identifier"),
                List.of("{\"version\":1," + partition + ",\"authority\":{\"identifier\":"
                        + "\"permguard://acme.com/global/eu-west-1/platform/audit-plane/default\"," + address + "}}",
                        "is not the authority-plane"),
                List.of("{\"version\":1," + partition + ",\"authority\":{\"identifier\":\"" + other + "\"," + address
                        + "}}", "is not of the document's org and partition"),
                List.of("{\"version\":1,\"org\":\"acme.org\",\"partition\":\"global\",\"authority\":{" + authority
                        + "}}", "is not of the document's org and partition"),
                List.of("{\"version\":1," + partition + ",\"authority\":{" + identifier
                        + ",\"url\":\"http://ap\",\"issuer\":\"i\"}}", "url is not https://"),
                List.of("{\"version\":1," + partition + ",\"authority\":{" + identifier
                        + ",\"url\":\"https:///path\",\"issuer\":\"i\"}}", "url is not https://"),
                List.of("{\"version\":1," + partition + ",\"authority\":{" + identifier
                        + ",\"url\":\"not a url\",\"issuer\":\"i\"}}", "url is not https://"),
                List.of("{\"version\":1," + partition + ",\"authority\":{" + identifier + ",\"url\":\"https://ap\"}}",
                        "names no issuer"),
                List.of("{\"version\":1," + partition + ",\"authority\":{" + identifier
                        + ",\"url\":\"https://ap\",\"issuer\":\"\"}}", "names no issuer"))) {
            var refusal = assertThrows(Refusal.class,
                    () -> Platform.parse(refused.get(0).getBytes(java.nio.charset.StandardCharsets.UTF_8)), refused.get(0));
            assertEquals(Refusal.MALFORMED_RESPONSE, refusal.code(), refused.get(0));
            assertEquals(Refusal.UNAVAILABLE, refusal.errorClass(), refused.get(0));
            assertTrue(refusal.getMessage().contains(refused.get(1)), refusal.getMessage());
        }
    }

    /**
     * SDKs: a resource of another org or partition than the Authority Plane's is refused {@code usage} before
     * a token is asked: no credential is shown to another installation, and the data plane gets no call.
     */
    @Test
    void aResourceOutsideThePlatformsPartitionIsRefused() throws Exception {
        for (String resource : List.of("permguard://acme.org/global/eu-west-1/platform/data-plane/billing-dp-01",
                "permguard://acme.com/0198f2aa-0000-7000-8000-000000000010/eu-west-1/platform/data-plane/billing-dp-01")) {
            try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                    var client = new Client(plane.endpoint, options(authority, certificate("orders", 3600))
                            .resource(resource).build())) {
                var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK), resource);
                assertEquals(Refusal.USAGE, refusal.code(), resource);
                assertEquals("usage: the resource " + resource + " is not of the Platform Plane's partition, "
                        + "acme.com/global: its tokens would be asked of another installation", refusal.getMessage());
                assertTrue(authority.asks.isEmpty(), "no token asked");
                assertEquals(1, authority.requests.get(), "the Platform Plane's document read, nothing else");
                assertTrue(plane.checker.seen.isEmpty(), "the data plane got no call");
            }
        }
    }

    /** The proof key of {@code keys}, as a caller holding a key pair in memory gives it with a token. */
    private static ProofKey proofKey(java.security.KeyPair keys) {
        return ProofKey.of(keys.getPrivate(), keys.getPublic());
    }

    /**
     * D-G6-4: a token given comes with the SDK's in-memory {@link ProofKey} or {@link Credential.Certificate};
     * where the key comes from is the caller's, and {@link ProofKey#of} refuses a public half that is not the
     * private key's.
     */
    @Test
    void aTokenGivenTakesItsProofKeyOrItsCertificateInMemory() throws Exception {
        var keys = Pki.keys("EC");
        var key = proofKey(keys);
        String given = accessToken("{\"jkt\":\"" + key.jkt() + "\"}", 600);
        var credential = Credential.fromToken(given, key);
        assertSame(key, credential.proofKey(), "the key given, the one its proofs are signed with");
        assertNull(credential.certificate(), "a DPoP token given shows no certificate");
        assertThrows(NullPointerException.class, () -> Credential.fromToken(given, (ProofKey) null));
        assertThrows(NullPointerException.class, () -> Credential.fromToken(given, (Credential.Certificate) null));
        var other = Pki.keys("EC");
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class,
                () -> ProofKey.of(keys.getPrivate(), other.getPublic())).code());
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class,
                () -> Credential.fromToken(given, proofKey(other))).code(), "bound to another key");
    }

    /** A JWT of {@code header} and {@code claims}, its signature a placeholder the client never checks. */
    private static String jwt(String header, String claims) {
        var encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString(header.getBytes(java.nio.charset.StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(claims.getBytes(java.nio.charset.StandardCharsets.UTF_8)) + ".c2ln";
    }

    /**
     * Credentials, 1. Create the CA (D-1141): a CA file holding an authority that constrains URI names,
     * permitted or excluded, is refused before any connection, naming the file and the DNS form; a CA
     * constrained to DNS names is trusted as any other, and a call goes through it.
     */
    @Test
    void aCaFileThatConstrainsUriNamesIsRefused() throws Exception {
        var uri = new GeneralSubtree[] {new GeneralSubtree(new GeneralName(GeneralName.uniformResourceIdentifier, "acme.com"))};
        for (var constraints : List.of(new NameConstraints(uri, null), new NameConstraints(null, uri))) {
            Path file = new Pki(constraints).caFile(Files.createTempDirectory(directory, "uri"));
            var refusal = assertThrows(Refusal.class, () -> new Client("https://localhost:7443",
                    Client.Options.builder().caFile(file).build()));
            assertEquals(Refusal.USAGE, refusal.code());
            for (String says : List.of(file.toString(), "constrains URI names", "DNS:<domain>")) {
                assertTrue(refusal.getMessage().contains(says), refusal.getMessage());
            }
        }
        var dns = new Pki(new NameConstraints(
                new GeneralSubtree[] {new GeneralSubtree(new GeneralName(GeneralName.dNSName, "localhost"))}, null));
        Path trusted = dns.caFile(Files.createTempDirectory(directory, "dns"));
        var keys = Pki.keys("EC");
        String given = accessToken("{\"jkt\":\"" + ProofKey.of(keys.getPrivate(), keys.getPublic()).jkt() + "\"}", 600);
        // The listener's certificate names `localhost`, inside the DNS subtree, and the data plane's
        // identifier as its URI SAN, which a DNS subtree leaves alone: proved with expectIdentifier.
        try (var plane = new Fakes.HttpPlane(dns, false, List.of(Fakes.RESOURCE));
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .expectIdentifier(true).credential(Credential.fromToken(given, proofKey(keys))).caFile(trusted).build())) {
            assertTrue(client.evaluate(ASK).decision());
        }
    }

    /** A client is refused before anything is sent when it cannot work: a credential in clear, no resource, no Platform Plane. */
    @Test
    void aClientThatCannotWorkIsRefusedAtConstruction() throws Exception {
        var credential = certificate("orders", 3600);
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> new Client("http://localhost:7443",
                Client.Options.builder().credential(credential).resource(Fakes.RESOURCE).build())).code());
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> new Client("https://localhost:7443",
                Client.Options.builder().credential(credential).platformEndpoint("https://p").build())).code());
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> new Client("grpcs://localhost:7443",
                Client.Options.builder().credential(credential).resource(Fakes.RESOURCE)
                        .platformEndpoint("http://platform").build())).code());
        // D-G6.s-10: the same words in the six SDKs.
        var path = assertThrows(Refusal.class, () -> new Client("https://localhost:7443", Client.Options.builder()
                .credential(credential).resource(Fakes.RESOURCE).platformEndpoint("https://p.acme.com/platform").build()));
        assertEquals(Refusal.USAGE, path.code());
        assertEquals("usage: the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: "
                + "not \"https://p.acme.com/platform\"", path.getMessage());
        assertEquals(Refusal.INVALID_ARGUMENT, assertThrows(Refusal.class, () -> new Client("https://localhost:7443",
                Client.Options.builder().resource("permguard://acme.com/global/eu-west-1/platform/control-plane/billing").build())).code());
        assertEquals(Refusal.INVALID_ARGUMENT, assertThrows(Refusal.class, () -> new Client("https://localhost:7443",
                Client.Options.builder().resource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01/tenants/platform/profile/native/zones/invoices").build())).code());
    }

    /** What a Plane checks, Header: a proof is signed with the credential's own key, of its algorithm. */
    @Test
    void aProofIsSignedWithTheCredentialsKey() throws Exception {
        for (var algorithm : Map.of("EC", "SHA256withECDSAinP1363Format", "EC384", "SHA384withECDSAinP1363Format",
                "Ed25519", "Ed25519", "RSA", "RSASSA-PSS").entrySet()) {
            var keys = Pki.keys(algorithm.getKey());
            var proofKey = ProofKey.of(keys.getPrivate(), keys.getPublic());
            String proof = proofKey.proof("POST", "https://dp/x", "token", "n");
            String[] parts = proof.split("\\.");
            var verifier = Signature.getInstance(algorithm.getValue());
            if (algorithm.getKey().equals("RSA")) {
                verifier.setParameter(new java.security.spec.PSSParameterSpec("SHA-256", "MGF1",
                        java.security.spec.MGF1ParameterSpec.SHA256, 32, 1));
            }
            verifier.initVerify(keys.getPublic());
            verifier.update((parts[0] + "." + parts[1]).getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            assertTrue(verifier.verify(java.util.Base64.getUrlDecoder().decode(parts[2])), algorithm.getKey());
            var claims = Fakes.part(proof, 1);
            assertEquals("n", claims.path("nonce").asText());
            assertEquals(Fakes.b64(Fakes.sha256("token".getBytes())), claims.path("ath").asText());
        }
        var other = Pki.keys("EC");
        var mine = Pki.keys("EC");
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> ProofKey.of(mine.getPrivate(), other.getPublic())).code());
        // RFC 7638, section 3.1: the thumbprint of its example RSA key.
        var jwk = new java.util.LinkedHashMap<String, String>();
        jwk.put("e", "AQAB");
        jwk.put("kty", "RSA");
        jwk.put("n", "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw");
        assertEquals("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", ProofKey.thumbprint(jwk));
    }

    /**
     * SDKs, Present the JWT at `/token`: a JWT file is read again for each token and presented as a client
     * assertion with a DPoP proof of a key the credential makes once, in memory, and shows no certificate;
     * the token is bound to that key and sent with a proof of it.
     */
    @Test
    void aJwtFileIsAClientAssertionBoundByDpopToAKeyOfItsOwn() throws Exception {
        Path file = jwtFile(issuerJwt("first"));
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, Credential.fromJwtFile(file)).build())) {
            authority.expiresIn = 3;
            assertTrue(client.evaluate(ASK).decision());
            Files.writeString(file, issuerJwt("second") + "\n");
            Thread.sleep(3_200);
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(2, authority.asks.size(), "a token each, the first expired");
            var first = authority.asks.get(0);
            var second = authority.asks.get(1);
            assertEquals(issuerJwt("first"), first.get("client_assertion"));
            assertEquals(issuerJwt("second"), second.get("client_assertion"), "the file read again for the next token");
            assertEquals(Fakes.JWT_BEARER, first.get("client_assertion_type"));
            assertEquals(Fakes.RESOURCE, first.get("resource"));
            assertEquals("false", first.get("certificate"), "no certificate beside a JWT");
            assertEquals("true", first.get("dpop"));
            assertEquals(first.get("jkt"), second.get("jkt"), "one key, made once");
            for (var call : plane.checker.seen) {
                assertEquals("DPoP", call.scheme());
                assertEquals(Fakes.BILLING, call.claims().path("sub").asText());
                if (call.proofJkt() != null) assertEquals(first.get("jkt"), call.proofJkt(), "the proof of the bound key");
            }
        }
    }

    /** A JWT provider is asked for each token; a JWT already spent is refused `invalid_client`, saying to replace it. */
    @Test
    void aJwtProviderIsAskedForEachTokenAndASpentJwtIsRefused() throws Exception {
        var calls = new AtomicInteger();
        String spent = issuerJwt("once");
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.GrpcPlane(pki, false);
                var client = new Client(plane.endpoint, options(authority, Credential.fromJwtProvider(() -> {
                    calls.incrementAndGet();
                    return spent;
                })).build())) {
            authority.expiresIn = 3;
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(1, calls.get());
            Thread.sleep(3_200);
            var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
            assertEquals(2, calls.get(), "asked again for the next token");
            assertEquals("invalid_client", refusal.code());
            assertTrue(refusal.getMessage().contains("already used") && refusal.getMessage().contains("replace it"),
                    refusal.getMessage());
            assertFalse(refusal.getMessage().contains(spent), "a JWT is never printed");
        }
        try (var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .credential(Credential.fromJwtProvider(() -> null)).caFile(ca).build())) {
            var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
            assertEquals(Refusal.USAGE, refusal.code());
            assertTrue(refusal.getMessage().contains("returned no JWT"), refusal.getMessage());
        }
    }

    /** Who can use mTLS: a JWT has no certificate, and a listener that asks for one is refused before anything is sent. */
    @Test
    void aCredentialWithoutACertificateIsRefusedTowardMutualTls() throws Exception {
        var keys = Pki.keys("EC");
        String given = accessToken("{\"jkt\":\"" + ProofKey.of(keys.getPrivate(), keys.getPublic()).jkt() + "\"}", 600);
        try (var authority = new Fakes.Authority(pki); var http = new Fakes.HttpPlane(pki, true, List.of());
                var grpc = new Fakes.GrpcPlane(pki, true)) {
            var asked = new AtomicInteger();
            for (Credential credential : List.of(Credential.fromJwtProvider(() -> {
                        asked.incrementAndGet();
                        return issuerJwt("never");
                    }), Credential.fromToken(given, proofKey(keys)))) {
                for (var endpoint : List.of(http.endpoint, grpc.endpoint)) {
                    try (var client = new Client(endpoint, options(authority, credential).build())) {
                        var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
                        assertEquals(Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED, refusal.code(), endpoint);
                        assertEquals("validation", refusal.errorClass());
                        assertTrue(refusal.getMessage().contains(Credential.CERT), refusal.getMessage());
                    }
                }
            }
            assertEquals(0, asked.get(), "no JWT read");
            assertTrue(authority.asks.isEmpty(), "no token asked");
            assertTrue(http.checker.seen.isEmpty() && grpc.checker.seen.isEmpty(), "nothing sent");
        }
    }

    /**
     * SDKs, Token: a DPoP token given with the key pair of its `cnf.jkt` is sent with a proof of that key,
     * never renewed; one for another resource, or expired, is refused before anything is sent; one not
     * bound to the key given, without `exp`, or not an access token is refused when it is given.
     */
    @Test
    void aDpopTokenGivenIsSentWithAProofOfItsKey() throws Exception {
        var keys = Pki.keys("EC");
        String jkt = ProofKey.of(keys.getPrivate(), keys.getPublic()).jkt();
        String given = accessToken("{\"jkt\":\"" + jkt + "\"}", 600);
        try (var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .credential(Credential.fromToken(given, proofKey(keys))).caFile(ca).build())) {
            assertTrue(client.evaluate(ASK).decision());
            assertTrue(client.evaluate(ASK).decision());
            var last = plane.checker.seen.get(plane.checker.seen.size() - 1);
            assertEquals("DPoP", last.scheme());
            assertEquals(jkt, last.proofJkt(), "the proof of the key given");
            assertEquals(jkt, last.claims().path("cnf").path("jkt").asText());
        }
        var elsewhere = Credential.fromToken(jwt("{\"typ\":\"at+jwt\"}", "{\"aud\":\"permguard://acme.com/global/"
                + "eu-west-1/platform/data-plane/other\",\"exp\":" + (Instant.now().getEpochSecond() + 600) + ",\"cnf\":{\"jkt\":\""
                + jkt + "\"}}"), proofKey(keys));
        var expired = Credential.fromToken(accessToken("{\"jkt\":\"" + jkt + "\"}", -5), proofKey(keys));
        try (var plane = new Fakes.HttpPlane(pki, false, List.of())) {
            for (var refused : Map.of(Refusal.USAGE, elsewhere, Refusal.UNAUTHENTICATED, expired).entrySet()) {
                try (var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .credential(refused.getValue()).caFile(ca).build())) {
                    assertEquals(refused.getKey(), assertThrows(Refusal.class, () -> client.evaluate(ASK)).code());
                }
            }
            assertTrue(plane.checker.seen.isEmpty(), "nothing sent");
        }
        var other = Pki.keys("EC");
        for (String refused : List.of(
                accessToken("{\"jkt\":\"" + ProofKey.of(other.getPrivate(), other.getPublic()).jkt() + "\"}", 600),
                accessToken("{\"jkt\":\"" + jkt + "\",\"x5t#S256\":\"x\"}", 600),
                jwt("{\"typ\":\"at+jwt\"}", "{\"aud\":\"" + Fakes.RESOURCE + "\",\"cnf\":{\"jkt\":\"" + jkt + "\"}}"),
                jwt("{\"typ\":\"JWT\"}", "{\"aud\":\"" + Fakes.RESOURCE + "\",\"exp\":1,\"cnf\":{\"jkt\":\"" + jkt + "\"}}"),
                "opaque-token", "two words")) {
            assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> Credential.fromToken(refused, proofKey(keys))).code(),
                    refused);
        }
        assertFalse(Credential.fromToken(given, proofKey(keys)).toString().contains(given.substring(0, 10)), "a token is never printed");
        assertThrows(IllegalArgumentException.class, () -> Client.Options.builder().header("Authorization", "Bearer x"));
        assertThrows(IllegalArgumentException.class, () -> Client.Options.builder().header("DPoP", "x"));
    }

    /**
     * SDKs, Token: a certificate-bound token given with its certificate and key is sent as `Bearer`
     * beside the certificate toward an mTLS listener; a TLS listener cannot check it, and it is refused there.
     */
    @Test
    void aCertificateBoundTokenGivenTravelsBesideItsCertificate() throws Exception {
        var keys = Pki.keys("EC");
        var issued = pki.issue(keys, List.of(), List.of(ORDERS), 3600);
        var certificate = new Credential.Certificate(List.of(issued, pki.ca), keys.getPrivate());
        String given = accessToken("{\"x5t#S256\":\"" + Fakes.x5t(issued) + "\"}", 600);
        try (var mtls = new Fakes.GrpcPlane(pki, true); var tls = new Fakes.HttpPlane(pki, false, List.of())) {
            var options = Client.Options.builder().resource(Fakes.RESOURCE)
                    .credential(Credential.fromToken(given, certificate)).caFile(ca).build();
            try (var client = new Client(mtls.endpoint, options)) {
                assertTrue(client.evaluate(ASK).decision());
            }
            var call = mtls.checker.seen.get(0);
            assertEquals("Bearer", call.scheme());
            assertEquals(Fakes.x5t(issued), call.peerX5t(), "the certificate on the connection");
            try (var client = new Client(tls.endpoint, options)) {
                var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
                assertEquals(Refusal.USAGE, refusal.code());
                assertEquals("validation", refusal.errorClass());
                assertEquals("usage: the token given is bound to its certificate (cnf.x5t#S256) and is sent beside it "
                        + "to listeners with mutual TLS only: this listener asks for no client certificate",
                        refusal.getMessage());
            }
            assertTrue(tls.checker.seen.isEmpty(), "nothing sent");
        }
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> Credential.fromToken(
                accessToken("{\"x5t#S256\":\"another\"}", 600), certificate)).code());
    }

    /**
     * D-G6-2: a token given names its one Plane by `aud`, a string or an array of one, checked when it is
     * given; asked, it is refused for another Plane, then toward a listener it does not reach, then expired.
     */
    @Test
    void aGivenTokensAudIsAStringOrAnArrayOfOne() throws Exception {
        var keys = Pki.keys("EC");
        String jkt = ProofKey.of(keys.getPrivate(), keys.getPublic()).jkt();
        long exp = Instant.now().getEpochSecond() + 600;
        String listed = jwt("{\"typ\":\"at+jwt\"}", "{\"aud\":[\"" + Fakes.RESOURCE + "\"],\"exp\":" + exp
                + ",\"cnf\":{\"jkt\":\"" + jkt + "\"}}");
        try (var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .credential(Credential.fromToken(listed, proofKey(keys))).caFile(ca).build())) {
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(Fakes.RESOURCE, plane.checker.seen.get(0).claims().path("aud").get(0).asText());
        }
        for (String aud : List.of("", ",\"aud\":[]", ",\"aud\":[\"" + Fakes.RESOURCE + "\",\"other\"]", ",\"aud\":7")) {
            String token = jwt("{\"typ\":\"at+jwt\"}", "{\"exp\":" + exp + aud + ",\"cnf\":{\"jkt\":\"" + jkt + "\"}}");
            var refusal = assertThrows(Refusal.class, () -> Credential.fromToken(token, proofKey(keys)), aud);
            assertEquals(Refusal.USAGE, refusal.code(), aud);
            assertEquals("usage: the token given names no `aud`, the one Plane it is for: a string, or an array of one",
                    refusal.getMessage());
        }
        var request = request("permguard://acme.com/global/eu-west-1/platform/data-plane/other", TokenRequest.Binding.DPOP);
        var elsewhere = assertThrows(Refusal.class, () -> Credential.fromToken(listed, proofKey(keys)).token(request));
        assertEquals("usage: the token given is not for " + request.resource()
                + ": its `aud` names another destination", elsewhere.getMessage());
        var expired = Credential.fromToken(accessToken("{\"jkt\":\"" + jkt + "\"}", -5), proofKey(keys));
        var refusal = assertThrows(Refusal.class, () -> expired.token(request(Fakes.RESOURCE, TokenRequest.Binding.DPOP)));
        assertEquals(Refusal.UNAUTHENTICATED, refusal.code());
        assertEquals("authorization", refusal.errorClass());
        assertTrue(refusal.getMessage().endsWith(": a token given is never renewed"), refusal.getMessage());
    }

    /** An extension: a credential of its own, outside the SDK, whose tokens come from a token service of its own. */
    private static final class OwnTokens implements Credential {
        volatile ProofKey key = ProofKey.generate();
        final List<TokenRequest> asked = new ArrayList<>();
        volatile String bound;

        @Override
        public Certificate certificate() {
            return null;
        }

        @Override
        public ProofKey proofKey() {
            return key;
        }

        @Override
        public Token token(TokenRequest request) {
            asked.add(request);
            String value = jwt("{\"typ\":\"at+jwt\"}", "{\"aud\":\"" + request.resource() + "\",\"cnf\":{\"jkt\":\""
                    + key.jkt() + "\"}}");
            return new Token(value, Token.Type.DPOP, Instant.now().plusSeconds(600), bound != null ? bound : key.jkt());
        }
    }

    /** An extension that reuses the SDK's token endpoint with a JWT of its own. */
    private static final class OwnAssertion implements Credential {
        final ProofKey key = ProofKey.generate();

        @Override
        public Certificate certificate() {
            return null;
        }

        @Override
        public ProofKey proofKey() {
            return key;
        }

        @Override
        public Token token(TokenRequest request) {
            return request.endpoint().exchangeAssertion(issuerJwt("extension"));
        }
    }

    /**
     * D31: a package outside the SDK implements the abstraction with no change to the SDK. The client asks it
     * the three questions: no certificate, so a TLS listener and a DPoP token; its proofs signed with its key;
     * a token for the resource, held while it serves; one bound to another key is never sent.
     */
    @Test
    void anExtensionImplementsTheAbstraction() throws Exception {
        var own = new OwnTokens();
        try (var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .credential(own).caFile(ca).build())) {
            assertTrue(client.evaluate(ASK).decision());
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(1, own.asked.size(), "one token, held");
            assertEquals(Fakes.RESOURCE, own.asked.get(0).resource());
            assertEquals(TokenRequest.Binding.DPOP, own.asked.get(0).binding());
            var last = plane.checker.seen.get(plane.checker.seen.size() - 1);
            assertEquals("DPoP", last.scheme());
            assertEquals(own.key.jkt(), last.proofJkt());
        }
        var lying = new OwnTokens();
        lying.bound = "another";
        try (var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .credential(lying).caFile(ca).build())) {
            assertEquals(Refusal.UNAUTHENTICATED, assertThrows(Refusal.class, () -> client.evaluate(ASK)).code());
            assertTrue(plane.checker.seen.isEmpty(), "nothing sent");
        }
        var reusing = new OwnAssertion();
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, reusing).build())) {
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(issuerJwt("extension"), authority.asks.get(0).get("client_assertion"));
            assertEquals(reusing.key.jkt(), authority.asks.get(0).get("jkt"), "bound to the extension's key");
        }
    }

    /**
     * SDKs: the one credential the environment names, by the `PERMGUARD_CREDENTIAL_*` variables; none, two,
     * or half of one is refused, naming the variables; `SPIFFE_ENDPOINT_SOCKET` alone is no credential.
     */
    @Test
    void theEnvironmentNamesOneCredential() throws Exception {
        Path[] files = pki.credential(directory, "orders", ORDERS, "EC", 3600);
        String cert = files[0].toString();
        String key = files[1].toString();
        String jwt = jwtFile(issuerJwt("env")).toString();
        assertTrue(Environment.credential(Map.of(Credential.CERT, cert, Credential.KEY, key)) instanceof CertificateFiles);
        assertTrue(Environment.credential(Map.of(Credential.CERT, cert, Credential.KEY, key, Credential.CHAIN, cert))
                .toString().contains("chain " + cert));
        assertTrue(Environment.credential(Map.of(Credential.SPIFFE_SOCKET, "unix:///run/spire/agent.sock"))
                instanceof WorkloadApi);
        assertTrue(Environment.credential(Map.of(Credential.SPIFFE_SOCKET, "unix:///s", Credential.SPIFFE_ID,
                "spiffe://acme.com/ns/checkout")).toString().contains("spiffe://acme.com/ns/checkout"));
        assertTrue(Environment.credential(Map.of(Credential.JWT_FILE, jwt)) instanceof JwtAssertion);
        String none = "usage: the environment names no credential: a certificate, PERMGUARD_CREDENTIAL_CERT and "
                + "PERMGUARD_CREDENTIAL_KEY (PERMGUARD_CREDENTIAL_CHAIN for its intermediates); an SVID, "
                + "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET (PERMGUARD_CREDENTIAL_SPIFFE_ID when it gives several); or a JWT, "
                + "PERMGUARD_CREDENTIAL_JWT_FILE. SPIFFE_ENDPOINT_SOCKET alone names none";
        String halfCertificate = "usage: a certificate is named by both PERMGUARD_CREDENTIAL_CERT and PERMGUARD_CREDENTIAL_KEY";
        Map<Map<String, String>, String> refused = Map.of(
                Map.of(), none,
                Map.of(Credential.SPIFFE_ENDPOINT_SOCKET, "unix:///s"), none,
                Map.of(Credential.CERT, cert), halfCertificate,
                Map.of(Credential.CHAIN, cert, Credential.KEY, key), halfCertificate,
                Map.of(Credential.SPIFFE_ID, "spiffe://acme.com/x"), "usage: an SVID is read from the Workload API "
                        + "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET names: PERMGUARD_CREDENTIAL_SPIFFE_ID alone names none",
                Map.of(Credential.JWT_FILE, jwt, Credential.SPIFFE_SOCKET, "unix:///s"), "usage: the environment names "
                        + "more than one credential (PERMGUARD_CREDENTIAL_SPIFFE_SOCKET, PERMGUARD_CREDENTIAL_JWT_FILE): "
                        + "a client has one",
                Map.of(Credential.JWT_FILE, jwt, Credential.KEY, key), "usage: the environment names more than one "
                        + "credential (PERMGUARD_CREDENTIAL_KEY, PERMGUARD_CREDENTIAL_JWT_FILE): a client has one");
        refused.forEach((env, message) -> {
            var refusal = assertThrows(Refusal.class, () -> Environment.credential(env), env.toString());
            assertEquals(Refusal.USAGE, refusal.code(), env.toString());
            assertEquals("validation", refusal.errorClass(), env.toString());
            assertEquals(message, refusal.getMessage(), env.toString());
        });
    }

    /** SEC-015: a private key or a JWT file others may read is refused when the credential is made, as the CLI refuses it. */
    @Test
    void sec_015_a_key_or_jwt_file_others_may_read_is_refused() throws Exception {
        Path[] files = pki.credential(directory, "orders", ORDERS, "EC", 3600);
        Files.setPosixFilePermissions(files[1], PosixFilePermissions.fromString("rw-r--r--"));
        var refusal = assertThrows(Refusal.class, () -> Credential.fromFiles(files[0], files[1]));
        assertEquals(Refusal.USAGE, refusal.code());
        assertTrue(refusal.getMessage().contains("chmod 600"), refusal.getMessage());
        Path jwt = jwtFile(issuerJwt("j"));
        Files.setPosixFilePermissions(jwt, PosixFilePermissions.fromString("rw-rw----"));
        refusal = assertThrows(Refusal.class, () -> Credential.fromJwtFile(jwt));
        assertEquals(Refusal.USAGE, refusal.code());
        assertTrue(refusal.getMessage().contains("the JWT file " + jwt
                + ": may be read by others than its owner: chmod 600 it"), refusal.getMessage());
        // The CLI's rule: the reader's own file is named, not linked to.
        Files.setPosixFilePermissions(jwt, PosixFilePermissions.fromString("rw-------"));
        Path linked = Files.createSymbolicLink(jwt.resolveSibling("linked.jwt"), jwt);
        refusal = assertThrows(Refusal.class, () -> Credential.fromJwtFile(linked));
        assertTrue(refusal.getMessage().contains("is a link: name the file itself"), refusal.getMessage());
    }

    /**
     * D-G6-3: the certificate, key and chain files are read when the credential is made, so a missing one is
     * refused then; read again when they change, the certificate held serving while a replacement is half-written.
     */
    @Test
    void certificateFilesAreReadWhenMadeAndAgainWhenTheyChange() throws Exception {
        var missing = assertThrows(Refusal.class, () -> Credential.fromFiles(directory.resolve("none.pem"),
                directory.resolve("none.key")));
        assertEquals(Refusal.USAGE, missing.code());
        assertEquals("validation", missing.errorClass());
        Path[] files = pki.credential(directory, "orders", ORDERS, "EC", 3600);
        var credential = Credential.fromFiles(files[0], files[1]);
        var first = credential.certificate();
        Files.writeString(files[0], "-----BEGIN CERTIFICATE-----\nhalf");
        Files.setLastModifiedTime(files[0], java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 3_000));
        assertTrue(first.same(credential.certificate()), "halfway through a replacement, the certificate held serves");
        assertEquals(first.leaf(), credential.certificate().leaf());
        pki.credential(directory, "orders", ORDERS, "EC", 7200);
        Files.setLastModifiedTime(files[0], java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 6_000));
        var second = credential.certificate();
        assertNotEquals(first.x5t(), second.x5t(), "the replaced certificate, read once it changed");
        assertEquals(ProofKey.of(second.key(), second.leaf().getPublicKey()).jkt(), credential.proofKey().jkt(),
                "and its key signs the proofs");
    }

    /** D-G6-2: a JWT file is read when the credential is made, so a missing file or one that holds no JWT is refused then. */
    @Test
    void aJwtFileIsReadWhenMade() throws Exception {
        var missing = assertThrows(Refusal.class, () -> Credential.fromJwtFile(directory.resolve("none.jwt")));
        assertEquals(Refusal.USAGE, missing.code());
        assertTrue(missing.getMessage().contains("the JWT file"), missing.getMessage());
        Path garbage = jwtFile("not a jwt");
        var refusal = assertThrows(Refusal.class, () -> Credential.fromJwtFile(garbage));
        assertEquals(Refusal.USAGE, refusal.code());
        assertFalse(refusal.getMessage().contains("not a jwt"), "a JWT file's content is never printed");
    }

    /** D-G6-2: `fromSpiffe` with no socket reads `SPIFFE_ENDPOINT_SOCKET`; neither is refused naming both. */
    @Test
    void fromSpiffeWithoutASocketReadsTheStandardVariable() {
        assertEquals("unix:///run/spire/agent.sock", WorkloadApi.socket(null,
                Map.of(Credential.SPIFFE_ENDPOINT_SOCKET, "unix:///run/spire/agent.sock")));
        assertEquals("tcp://127.0.0.1:8081", WorkloadApi.socket("tcp://127.0.0.1:8081",
                Map.of(Credential.SPIFFE_ENDPOINT_SOCKET, "unix:///run/spire/agent.sock")), "the socket given first");
        var refusal = assertThrows(Refusal.class, () -> WorkloadApi.socket(null, Map.of()));
        assertEquals(Refusal.USAGE, refusal.code());
        assertEquals("usage: an SVID is read from the Workload API: its socket, or SPIFFE_ENDPOINT_SOCKET",
                refusal.getMessage());
        org.junit.jupiter.api.Assumptions.assumeTrue(System.getenv(Credential.SPIFFE_ENDPOINT_SOCKET) == null,
                Credential.SPIFFE_ENDPOINT_SOCKET + " is set in this environment");
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, Credential::fromSpiffe).code());
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> Credential.fromSpiffe(null, "spiffe://a/b")).code());
    }

    /** D-G6-2: a token is held by the thumbprint it is bound to: a proof key that changes asks a new token. */
    @Test
    void aProofKeyThatChangesIsANewToken() throws Exception {
        var own = new OwnTokens();
        try (var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .credential(own).caFile(ca).build())) {
            assertTrue(client.evaluate(ASK).decision());
            String before = own.key.jkt();
            own.key = ProofKey.generate();
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(2, own.asked.size(), "a new token for the new key");
            var last = plane.checker.seen.get(plane.checker.seen.size() - 1);
            assertEquals(own.key.jkt(), last.proofJkt());
            assertEquals(own.key.jkt(), last.claims().path("cnf").path("jkt").asText());
            assertNotEquals(before, last.proofJkt());
        }
    }

    /**
     * An external PKI, 5. Exchange it for a token (step 4): a certificate an external PKI names by its own
     * names, DNS names or a URI of its own, is read and asks its token with no {@code client_id}, its source's
     * rules naming it; one with its {@code permguard://} URI SAN among them sends that Permguard ID; one naming
     * two Permguard IDs is refused when the credential is made, from its files or given with a token.
     */
    @Test
    void aCertificateSendsAClientIdOnlyWhenItNamesAPermguardId() throws Exception {
        record Named(List<String> dns, List<String> uris, String clientId) { }
        var cases = List.of(
                new Named(List.of("orders.apps.acme.internal"), List.of(), null),
                new Named(List.of(), List.of("https://id.acme.internal/app/orders"), null),
                new Named(List.of("orders.acme.com"), List.of("https://id.acme.internal/app/orders", ORDERS), ORDERS),
                new Named(List.of(), List.of(ORDERS), ORDERS));
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, true, List.of())) {
            for (int index = 0; index < cases.size(); index++) {
                var named = cases.get(index);
                Path[] files = pki.credential(directory, "external-" + index, named.dns(), named.uris(), "EC", 3600);
                var credential = Credential.fromFiles(files[0], files[1]);
                assertEquals(named.clientId(), credential.certificate().clientId(), named.toString());
                try (var client = new Client(plane.endpoint, options(authority, credential).build())) {
                    assertTrue(client.evaluate(ASK).decision(), named.toString());
                }
                assertEquals(index + 1, authority.asks.size(), "one token per certificate");
                var ask = authority.asks.get(index);
                assertEquals(named.clientId(), ask.get("client_id"), named.toString());
                assertEquals("true", ask.get("certificate"), "the certificate goes to /token");
            }
        }
        var keys = Pki.keys("EC");
        var twice = pki.issue(keys, List.of(), List.of(ORDERS, "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices"), 3600);
        Path[] files = pki.credential(directory, "twice", List.of(),
                List.of(ORDERS, "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices"), "EC", 3600);
        var refused = assertThrows(Refusal.class, () -> Credential.fromFiles(files[0], files[1]));
        assertEquals(Refusal.USAGE, refused.code());
        assertTrue(refused.getMessage().contains("names 2 Permguard IDs"), refused.getMessage());
        var certificate = new Credential.Certificate(List.of(twice, pki.ca), keys.getPrivate());
        String given = accessToken("{\"x5t#S256\":\"" + Fakes.x5t(twice) + "\"}", 600);
        refused = assertThrows(Refusal.class, () -> Credential.fromToken(given, certificate));
        assertEquals(Refusal.USAGE, refused.code());
        assertTrue(refused.getMessage().contains("names 2 Permguard IDs"), refused.getMessage());
    }

    /** A certificate with its chain in a file of its own: the intermediates follow the certificate on the wire. */
    @Test
    void aChainFileFollowsTheCertificate() throws Exception {
        Path[] files = pki.credential(directory, "orders", ORDERS, "EC", 3600);
        String both = Files.readString(files[0]);
        int split = both.indexOf("-----BEGIN CERTIFICATE-----", 1);
        Files.writeString(files[0], both.substring(0, split));
        Path chain = directory.resolve("chain.pem");
        Files.writeString(chain, both.substring(split));
        var credential = Credential.fromFiles(files[0], files[1], chain);
        var shown = credential.certificate();
        assertEquals(2, shown.chain().size(), "the certificate, then its chain");
        assertEquals(pki.ca, shown.chain().get(1));
        assertEquals(ORDERS, shown.clientId());
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, true, List.of());
                var client = new Client(plane.endpoint, options(authority, credential).build())) {
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(ORDERS, authority.asks.get(0).get("client_id"));
        }
    }

    /** Without a Platform Plane a built-in credential asks no token, and the refusal names where to read it. */
    @Test
    void aBuiltInCredentialWithoutAPlatformPlaneIsRefused() throws Exception {
        org.junit.jupiter.api.Assumptions.assumeTrue(System.getenv(Client.PLATFORM_ENDPOINT) == null,
                Client.PLATFORM_ENDPOINT + " is set in this environment");
        try (var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .credential(Credential.fromJwtProvider(() -> issuerJwt("p"))).caFile(ca).build())) {
            var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
            assertEquals(Refusal.USAGE, refusal.code());
            assertEquals("usage: a credential that exchanges at the token endpoint needs the Platform Plane, where the "
                    + "Authority Plane is read: platformEndpoint or " + Client.PLATFORM_ENDPOINT, refusal.getMessage());
            assertTrue(plane.checker.seen.isEmpty());
        }
    }
}
