// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.Signature;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The credential of a client, end to end against stand-ins that check what the Planes check: the
 * token asked at the Authority Plane the Platform Plane names, for the resource given, of the
 * listener's profile, bound to the attestation's key, renewed, rotated, and refused when it is not
 * the one asked.
 */
class CredentialsTest {
    private static final String ORDERS = "permguard://acme.com/global/eu-west-1/application/orders";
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

    private Client.Options.Builder options(Fakes.Authority authority, Credentials credentials) {
        return Client.Options.builder()
                .resource(Fakes.RESOURCE)
                .credentials(credentials)
                .platformEndpoint(authority.url)
                .caFile(ca);
    }

    private Credentials certificate(String name, long seconds) throws Exception {
        Path[] files = pki.attestation(directory, name, ORDERS, "EC", seconds);
        return Credentials.fromFiles(files[0], files[1]);
    }

    private Path keyFile() throws Exception {
        Path file = directory.resolve("sdk.key");
        Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(file, "access_key: pgak_test\nsecret_key: pgsk_test\n");
        return file;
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

    /** Who can use mTLS: an access key's token is a bearer toward TLS, and it reaches no mTLS listener. */
    @Test
    void anAccessKeyIsABearerOnTlsAndRefusedOnMutualTls() throws Exception {
        try (var authority = new Fakes.Authority(pki); var tls = new Fakes.HttpPlane(pki, false, List.of());
                var mtls = new Fakes.GrpcPlane(pki, true)) {
            var options = options(authority, Credentials.fromSecretKeyFile(keyFile())).build();
            try (var client = new Client(tls.endpoint, options)) {
                assertTrue(client.evaluate(ASK).decision());
            }
            assertEquals("Bearer", tls.checker.seen.get(0).scheme());
            assertEquals("true", authority.asks.get(0).get("basic"));
            assertEquals("false", authority.asks.get(0).get("certificate"));
            try (var client = new Client(mtls.endpoint, options)) {
                var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
                assertEquals(Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED, refusal.code());
            }
            assertTrue(mtls.checker.seen.isEmpty(), "nothing sent to the mTLS listener");
        }
    }

    /** D-269: an Authority Plane that binds every token refuses a bearer ask; the client binds a key of its own. */
    @Test
    void anAccessKeyBindsAKeyWhereTheAuthorityPlaneBindsEveryToken() throws Exception {
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, Credentials.fromSecretKeyFile(keyFile())).build())) {
            authority.bindEveryToken = true;
            assertTrue(client.evaluate(ASK).decision());
            assertEquals("DPoP", plane.checker.seen.get(plane.checker.seen.size() - 1).scheme());
        }
    }

    /** A token that is not the one asked is never sent: another audience, issuer, type or confirmation. */
    @Test
    void aTokenThatIsNotTheOneAskedIsRefused() throws Exception {
        Map<String, java.util.function.Function<Map<String, Object>, Map<String, Object>>> tampers = Map.of(
                "aud", claims -> { claims.put("aud", "permguard://acme.com/global/eu-west-1/data-plane/other"); return claims; },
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
            assertTrue(client.evaluate(ASK).decision(), "renewal failed: the held token serves");
            authority.down = false;
            assertTrue(client.evaluate(ASK).decision());
            assertEquals(2, authority.asks.size(), "renewed once the Authority Plane answers");
        }
    }

    /** SEC-020: a new certificate is a new token and a new connection that shows it. */
    @Test
    void sec_020_a_rotated_certificate_is_a_new_token_and_a_new_connection() throws Exception {
        try (var authority = new Fakes.Authority(pki); var tls = new Fakes.HttpPlane(pki, false, List.of());
                var mtls = new Fakes.HttpPlane(pki, true, List.of())) {
            Path[] files = pki.attestation(directory, "orders", ORDERS, "EC", 3600);
            var credentials = Credentials.fromFiles(files[0], files[1]);
            try (var onTls = new Client(tls.endpoint, options(authority, credentials).build());
                    var onMtls = new Client(mtls.endpoint, options(authority, credentials).build())) {
                onTls.evaluate(ASK);
                onMtls.evaluate(ASK);
                pki.attestation(directory, "orders", ORDERS, "EC", 7200);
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

    /** Run a Plane with its attestation: an expired certificate gets no new token. */
    @Test
    void anExpiredAttestationGetsNoToken() throws Exception {
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, certificate("orders", -10)).build())) {
            assertEquals(Refusal.UNAUTHENTICATED, assertThrows(Refusal.class, () -> client.evaluate(ASK)).code());
            assertTrue(authority.asks.isEmpty());
        }
    }

    /** `expect_identifier`: the data plane is trusted only when its certificate's URI SAN is the resource. */
    @Test
    void expectIdentifierTrustsOnlyTheResource() throws Exception {
        try (var authority = new Fakes.Authority(pki);
                var right = new Fakes.HttpPlane(pki, false, List.of(Fakes.RESOURCE));
                var wrong = new Fakes.HttpPlane(pki, false, List.of("permguard://acme.com/global/eu-west-1/data-plane/other"))) {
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

    /** The Platform Plane names the Authority Plane; another one on a later read is another installation, never followed. */
    @Test
    void thePlatformDocumentIsCheckedAndAnotherAuthorityPlaneIsNeverFollowed() throws Exception {
        try (var authority = new Fakes.Authority(pki)) {
            var platform = new Platform(java.net.URI.create(authority.url), Tls.trust(ca), java.time.Duration.ofSeconds(5),
                    java.time.Duration.ZERO);
            assertEquals(Fakes.AUTHORITY, platform.document().authority().toString());
            authority.issuer = authority.url + "/issuer";
            assertEquals(authority.url + "/issuer", platform.document().issuer(), "a new issuer of the same one, followed");
            authority.authority = "permguard://acme.com/global/eu-west-1/audit-plane";
            assertEquals(Fakes.AUTHORITY, platform.document().authority().toString(), "a malformed document, not followed");
            authority.authority = "permguard://acme.com/global/us-east-1/authority-plane";
            assertEquals(Fakes.AUTHORITY, platform.document().authority().toString(),
                    "another Authority Plane: another installation, never followed");
            authority.authority = Fakes.AUTHORITY;
            authority.down = true;
            assertEquals(Fakes.AUTHORITY, platform.document().authority().toString(), "an unreachable one, the held serves");
            authority.down = false;
            authority.issuer = authority.url;
            var held = platform.document();
            assertEquals(authority.url, held.issuer());
        }
        for (String document : List.of("{\"version\":2}", "not json",
                "{\"version\":1,\"org\":\"acme.com\",\"partition\":\"global\",\"platform\":\"permguard://acme.com/global/r/platform-plane\","
                        + "\"authority\":{\"identifier\":\"permguard://acme.com/global/r/authority-plane\",\"url\":\"http://ap\",\"issuer\":\"i\"}}")) {
            assertThrows(Refusal.class, () -> Platform.parse(document.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        }
    }

    /** A resource of another partition than the Platform Plane's is refused before a token is asked. */
    @Test
    void aResourceOutsideThePlatformsPartitionIsRefused() throws Exception {
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, options(authority, certificate("orders", 3600))
                        .resource("permguard://acme.org/global/eu-west-1/data-plane/billing-dp-01").build())) {
            assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> client.evaluate(ASK)).code());
            assertTrue(authority.asks.isEmpty());
        }
    }

    /** A JWT of {@code header} and {@code claims}, its signature a placeholder the client never checks. */
    private static String jwt(String header, String claims) {
        var encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString(header.getBytes(java.nio.charset.StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(claims.getBytes(java.nio.charset.StandardCharsets.UTF_8)) + ".c2ln";
    }

    /**
     * A given token is sent as a bearer, never renewed; a header never carries one. It is a bearer for
     * one data plane: the resource is required, and an access token bound to no key whose audience is
     * the resource, else refused before anything is sent.
     */
    @Test
    void aGivenTokenIsABearer() throws Exception {
        String given = jwt("{\"typ\":\"at+jwt\"}", "{\"aud\":\"" + Fakes.RESOURCE + "\"}");
        try (var plane = new Fakes.HttpPlane(pki, false, List.of());
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .credentials(Credentials.fromToken(given)).caFile(ca).build())) {
            client.evaluate(ASK);
            assertEquals("Bearer", plane.checker.seen.get(0).scheme());
        }
        for (String refused : List.of(
                jwt("{\"typ\":\"at+jwt\"}", "{\"aud\":\"permguard://acme.com/global/eu-west-1/data-plane/other\"}"),
                jwt("{\"typ\":\"at+jwt\"}", "{\"aud\":\"" + Fakes.RESOURCE + "\",\"cnf\":{\"jkt\":\"x\"}}"),
                jwt("{\"typ\":\"JWT\"}", "{\"aud\":\"" + Fakes.RESOURCE + "\"}"),
                "opaque-token")) {
            var options = Client.Options.builder().resource(Fakes.RESOURCE)
                    .credentials(Credentials.fromToken(refused)).caFile(ca).build();
            assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> new Client("https://localhost:7443", options)).code(),
                    refused);
        }
        var withoutResource = Client.Options.builder().credentials(Credentials.fromToken(given)).caFile(ca).build();
        assertEquals(Refusal.USAGE,
                assertThrows(Refusal.class, () -> new Client("https://localhost:7443", withoutResource)).code());
        assertThrows(IllegalArgumentException.class, () -> Client.Options.builder().header("Authorization", "Bearer x"));
        assertThrows(IllegalArgumentException.class, () -> Client.Options.builder().header("DPoP", "x"));
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> Credentials.fromToken("two words")).code());
    }

    /**
     * Attestation, 1. Create the CA (D-1141): a CA file holding an authority that constrains URI names,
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
        String given = jwt("{\"typ\":\"at+jwt\"}", "{\"aud\":\"" + Fakes.RESOURCE + "\"}");
        // The listener's certificate names `localhost`, inside the DNS subtree, and the data plane's
        // identifier as its URI SAN, which a DNS subtree leaves alone: proved with expectIdentifier.
        try (var plane = new Fakes.HttpPlane(dns, false, List.of(Fakes.RESOURCE));
                var client = new Client(plane.endpoint, Client.Options.builder().resource(Fakes.RESOURCE)
                        .expectIdentifier(true).credentials(Credentials.fromToken(given)).caFile(trusted).build())) {
            assertTrue(client.evaluate(ASK).decision());
        }
    }

    /** A client is refused before anything is sent when it cannot work: a credential in clear, no resource, no Platform Plane. */
    @Test
    void aClientThatCannotWorkIsRefusedAtConstruction() throws Exception {
        var credentials = certificate("orders", 3600);
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> new Client("http://localhost:7443",
                Client.Options.builder().credentials(credentials).resource(Fakes.RESOURCE).build())).code());
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> new Client("https://localhost:7443",
                Client.Options.builder().credentials(credentials).platformEndpoint("https://p").build())).code());
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> new Client("grpcs://localhost:7443",
                Client.Options.builder().credentials(credentials).resource(Fakes.RESOURCE)
                        .platformEndpoint("http://platform").build())).code());
        assertEquals(Refusal.INVALID_ARGUMENT, assertThrows(Refusal.class, () -> new Client("https://localhost:7443",
                Client.Options.builder().resource("permguard://acme.com/global/eu-west-1/control-plane/billing").build())).code());
        assertEquals(Refusal.INVALID_ARGUMENT, assertThrows(Refusal.class, () -> new Client("https://localhost:7443",
                Client.Options.builder().resource("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01/tenants/application/profile/native/zones/invoices").build())).code());
    }

    /** SDKs: the one credential the environment names; none, two, or half a certificate is refused. */
    @Test
    void theEnvironmentNamesOneCredential() {
        assertEquals(Credentials.Kind.ACCESS_KEY, Credentials.fromEnv(Map.of(Credentials.SECRET_KEY_FILE, "k")).kind);
        assertEquals(Credentials.Kind.CERTIFICATE, Credentials.fromEnv(Map.of(
                Credentials.TLS_CERT_FILE, "c", Credentials.TLS_KEY_FILE, "k")).kind);
        var spiffe = Credentials.fromEnv(Map.of(Credentials.SPIFFE_ENDPOINT_SOCKET, "unix:///run/spire/agent.sock"));
        assertEquals(Credentials.Kind.SPIFFE, spiffe.kind);
        assertNull(spiffe.spiffeId);
        for (var env : List.<Map<String, String>>of(Map.of(),
                Map.of(Credentials.TLS_CERT_FILE, "c"),
                Map.of(Credentials.SECRET_KEY_FILE, "k", Credentials.SPIFFE_ENDPOINT_SOCKET, "unix:///s"),
                Map.of(Credentials.SECRET_KEY_FILE, "k", Credentials.TLS_CERT_FILE, "c", Credentials.TLS_KEY_FILE, "k"))) {
            assertEquals(Refusal.USAGE, assertThrows(Refusal.class, () -> Credentials.fromEnv(env)).code(), env.toString());
        }
        assertFalse(Credentials.fromToken("e30.e30.c2ln").toString().contains("e30"), "a token is never printed");
    }

    /** SEC-015: a private key or a secret key file others may read is refused. */
    @Test
    void sec_015_a_key_file_others_may_read_is_refused() throws Exception {
        try (var authority = new Fakes.Authority(pki); var plane = new Fakes.HttpPlane(pki, false, List.of())) {
            Path[] files = pki.attestation(directory, "orders", ORDERS, "EC", 3600);
            Files.setPosixFilePermissions(files[1], PosixFilePermissions.fromString("rw-r--r--"));
            try (var client = new Client(plane.endpoint, options(authority, Credentials.fromFiles(files[0], files[1])).build())) {
                var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
                assertEquals(Refusal.USAGE, refusal.code());
                assertTrue(refusal.getMessage().contains("chmod 600"), refusal.getMessage());
            }
            Path key = keyFile();
            Files.setPosixFilePermissions(key, PosixFilePermissions.fromString("rw-rw----"));
            try (var client = new Client(plane.endpoint, options(authority, Credentials.fromSecretKeyFile(key)).build())) {
                var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
                assertEquals(Refusal.USAGE, refusal.code());
                assertTrue(refusal.getMessage().contains("the secret key file " + key
                        + ": may be read by others than its owner: chmod 600 it"), refusal.getMessage());
            }
            // The CLI's rule: the reader's own file is named, not linked to.
            Files.setPosixFilePermissions(key, PosixFilePermissions.fromString("rw-------"));
            Path linked = Files.createSymbolicLink(key.resolveSibling("linked.key"), key);
            try (var client = new Client(plane.endpoint, options(authority, Credentials.fromSecretKeyFile(linked)).build())) {
                var refusal = assertThrows(Refusal.class, () -> client.evaluate(ASK));
                assertTrue(refusal.getMessage().contains("is a link: name the file itself"), refusal.getMessage());
            }
            assertTrue(authority.asks.isEmpty(), "nothing read, nothing asked");
        }
    }

    /** What a Plane checks, Header: a proof is signed with the attestation's own key, of its algorithm. */
    @Test
    void aProofIsSignedWithTheAttestationsKey() throws Exception {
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
}
