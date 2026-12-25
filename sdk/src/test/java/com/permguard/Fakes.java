// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.permguard.internal.grpc.v1.EvaluateRequest;
import com.permguard.internal.grpc.v1.EvaluateResponse;
import com.permguard.internal.grpc.v1.PolicyDecisionPointGrpc;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import io.grpc.Contexts;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerInterceptors;
import io.grpc.Status;
import io.grpc.TlsServerCredentials;
import io.grpc.stub.StreamObserver;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;

/**
 * Stand-ins for the Platform Plane, the Authority Plane and a data plane, each checking what the
 * real one checks of a client: the proof's signature, {@code htm}, {@code htu}, {@code ath} and
 * nonce, and a token's confirmation against the proof's key or the certificate on the connection.
 */
final class Fakes {
    static final ObjectMapper JSON = new ObjectMapper();
    static final String AUTHORITY = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
    static final String RESOURCE = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
    static final String JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    static final String BILLING = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
    /** What the lab's source maps an external PKI's certificate to, named by the PKI's own names alone. */
    static final String ORDERS = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";

    private Fakes() {}

    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static byte[] sha256(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    static JsonNode part(String jwt, int index) throws IOException {
        return JSON.readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[index]));
    }

    /** A proof checked as a Plane checks it: its {@code jwk}'s RFC 7638 thumbprint, or an error. */
    record Proof(JsonNode claims, String jkt, PublicKey key) {}

    static Proof proof(String proof, String htm, String htu, String token) throws Exception {
        JsonNode header = part(proof, 0);
        JsonNode claims = part(proof, 1);
        assertEquals("dpop+jwt", header.path("typ").asText());
        assertEquals("ES256", header.path("alg").asText());
        JsonNode jwk = header.path("jwk");
        assertEquals(4, jwk.size(), "the jwk holds the public key alone");
        PublicKey key = ecKey(jwk);
        String[] parts = proof.split("\\.");
        var verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
        verifier.initVerify(key);
        verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        assertTrue(verifier.verify(Base64.getUrlDecoder().decode(parts[2])), "the proof's signature");
        assertEquals(htm, claims.path("htm").asText());
        assertEquals(htu, claims.path("htu").asText());
        assertTrue(Math.abs(claims.path("iat").asLong() - System.currentTimeMillis() / 1000) <= 60, "iat");
        assertEquals(22, claims.path("jti").asText().length(), "128 random bits");
        if (token == null) {
            assertTrue(claims.path("ath").isMissingNode(), "no ath at the token endpoint");
        } else {
            assertEquals(b64(sha256(token.getBytes(StandardCharsets.US_ASCII))), claims.path("ath").asText());
        }
        String canonical = "{\"crv\":\"" + jwk.path("crv").asText() + "\",\"kty\":\"EC\",\"x\":\""
                + jwk.path("x").asText() + "\",\"y\":\"" + jwk.path("y").asText() + "\"}";
        return new Proof(claims, b64(sha256(canonical.getBytes(StandardCharsets.UTF_8))), key);
    }

    private static PublicKey ecKey(JsonNode jwk) throws Exception {
        assertEquals("P-256", jwk.path("crv").asText());
        var parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        var spec = parameters.getParameterSpec(ECParameterSpec.class);
        var point = new ECPoint(new BigInteger(1, Base64.getUrlDecoder().decode(jwk.path("x").asText())),
                new BigInteger(1, Base64.getUrlDecoder().decode(jwk.path("y").asText())));
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, spec));
    }

    static String x5t(Certificate certificate) throws Exception {
        return b64(sha256(certificate.getEncoded()));
    }

    static X509Certificate peer(SSLSession session) {
        try {
            return (X509Certificate) session.getPeerCertificates()[0];
        } catch (SSLPeerUnverifiedException none) {
            return null;
        }
    }

    static void answer(HttpExchange exchange, int status, String body, Map<String, String> headers) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        headers.forEach(exchange.getResponseHeaders()::set);
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    static HttpsServer https(Pki pki, List<String> uris, boolean need, boolean want) throws Exception {
        var server = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(pki.server(uris)) {
            @Override
            public void configure(HttpsParameters parameters) {
                var ssl = getSSLContext().getDefaultSSLParameters();
                // Setting one of the two clears the other: the one asked is set last.
                if (want) ssl.setWantClientAuth(true);
                if (need) ssl.setNeedClientAuth(true);
                parameters.setSSLParameters(ssl);
            }
        });
        return server;
    }

    /** The Platform Plane and the Authority Plane, on one listener that asks a certificate without requiring it. */
    static final class Authority implements AutoCloseable {
        final HttpsServer server;
        final String url;
        /** The token requests answered with a token. */
        final List<Map<String, String>> asks = new CopyOnWriteArrayList<>();
        final AtomicInteger nonceRefusals = new AtomicInteger();
        volatile String authority = AUTHORITY;
        /** The Authority Plane's address the document names, this server's own when {@code null}. */
        volatile String authorityUrl;
        /** Every request this server received, its document and its token endpoint alike. */
        final AtomicInteger requests = new AtomicInteger();
        volatile String issuer;
        volatile long expiresIn = 600;
        volatile boolean down;
        /** Whether the token endpoint refuses every credential, {@code invalid_client}, as for a suspended identity. */
        /** The status the Authority Plane answers every request with while it is down. */
        volatile int downStatus = 503;
        volatile boolean refuse;
        /** The client assertions admitted: one presented again is refused, as a spent JWT is. */
        final java.util.Set<String> spent = java.util.concurrent.ConcurrentHashMap.newKeySet();
        /** What the next token is changed to: a wrong {@code aud}, {@code iss}, type or confirmation. */
        volatile Function<Map<String, Object>, Map<String, Object>> tamper = claims -> claims;
        volatile String tokenType;
        private volatile String nonce = "authority-nonce-1";

        Authority(Pki pki) throws Exception {
            server = https(pki, List.of(), false, true);
            server.createContext("/", this::handle);
            server.start();
            url = "https://localhost:" + server.getAddress().getPort();
            issuer = url;
        }

        private void handle(HttpExchange exchange) throws IOException {
            requests.incrementAndGet();
            try {
                if (down) {
                    answer(exchange, downStatus, "{\"code\":\"unavailable\",\"message\":\"down\"}", Map.of());
                } else if (exchange.getRequestURI().getPath().equals("/.well-known/permguard-platform")) {
                    answer(exchange, 200, "{\"version\":1,\"platform\":\"permguard://acme.com/global/eu-west-1/platform/platform-plane\","
                            + "\"org\":\"acme.com\",\"partition\":\"global\",\"authority\":{\"identifier\":\"" + authority
                            + "\",\"url\":\"" + (authorityUrl == null ? url : authorityUrl) + "\",\"issuer\":\"" + issuer + "\"},\"audit\":{},\"inventory\":{},"
                            + "\"infrastructure\":{\"sources\":[{\"name\":\"local\",\"kind\":\"x509\"}]},"
                            + "\"digest\":\"sha256:00\"}", Map.of());
                } else if (refuse) {
                    answer(exchange, 401, "{\"error\":\"invalid_client\"}", Map.of());
                } else {
                    token(exchange);
                }
            } catch (Exception | AssertionError failure) {
                answer(exchange, 500, "{\"error\":\"server_error\",\"error_description\":\""
                        + failure.getMessage().replace('"', '\'') + "\"}", Map.of());
            }
        }

        private void token(HttpExchange exchange) throws Exception {
            Map<String, String> form = java.util.Arrays.stream(
                            new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8).split("&"))
                    .map(pair -> pair.split("=", 2))
                    .collect(Collectors.toMap(pair -> pair[0], pair -> URLDecoder.decode(pair[1], StandardCharsets.UTF_8)));
            var ask = new java.util.HashMap<>(form);
            X509Certificate certificate = peer(((HttpsExchange) exchange).getSSLSession());
            String dpop = exchange.getRequestHeaders().getFirst("DPoP");
            assertTrue(exchange.getRequestHeaders().getFirst("Authorization") == null, "no secret in a header");
            ask.put("certificate", String.valueOf(certificate != null));
            ask.put("dpop", String.valueOf(dpop != null));
            String assertion = form.get("client_assertion");
            String subject;
            if (assertion != null) {
                // private_key_jwt: the JWT is the client's authentication, bound to the proof's key.
                assertEquals(JWT_BEARER, form.get("client_assertion_type"));
                assertTrue(certificate == null, "a client authenticates once: no certificate beside an assertion");
                assertTrue(form.get("client_id") == null, "no client_id beside the assertion");
                if (dpop == null) {
                    answer(exchange, 400, "{\"error\":\"invalid_dpop_proof\",\"error_description\":\"a JWT's token "
                            + "is bound to the caller's key\"}", Map.of());
                    return;
                }
                subject = BILLING;
            } else {
                assertTrue(certificate != null, "a certificate on the connection");
                var uris = certificate.getSubjectAlternativeNames().stream()
                        .filter(name -> java.util.Objects.equals(name.get(0), 6)).map(name -> (String) name.get(1)).toList();
                // A client_id, when sent, is a URI SAN of the certificate; without one, an external PKI's
                // certificate, the lab's source maps the PKI's own names to orders.
                String clientId = form.get("client_id");
                assertTrue(clientId == null || uris.contains(clientId), "client_id is a URI SAN of the certificate");
                subject = clientId == null ? ORDERS : clientId;
            }
            var cnf = new java.util.LinkedHashMap<String, Object>();
            String type = "Bearer";
            if (dpop != null) {
                Proof proof = proof(dpop, "POST", url + "/authority/v1/token", null);
                if (!nonce.equals(proof.claims().path("nonce").asText(null))) {
                    nonceRefusals.incrementAndGet();
                    answer(exchange, 400, "{\"error\":\"use_dpop_nonce\",\"error_description\":\"sign again\"}",
                            Map.of("DPoP-Nonce", nonce));
                    return;
                }
                if (certificate != null) {
                    var verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
                    verifier.initVerify(certificate.getPublicKey());
                    String[] parts = dpop.split("\\.");
                    verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
                    assertTrue(verifier.verify(Base64.getUrlDecoder().decode(parts[2])), "the proof is the certificate's key");
                }
                if (assertion != null && !spent.add(assertion)) {
                    answer(exchange, 401, "{\"error\":\"invalid_client\"}", Map.of());
                    return;
                }
                ask.put("jkt", proof.jkt());
                cnf.put("jkt", proof.jkt());
                type = "DPoP";
            } else {
                cnf.put("x5t#S256", x5t(certificate));
            }
            asks.add(ask);
            var claims = new java.util.LinkedHashMap<String, Object>();
            claims.put("iss", issuer);
            claims.put("sub", subject);
            claims.put("aud", form.get("resource"));
            claims.put("exp", System.currentTimeMillis() / 1000 + expiresIn);
            claims.put("cnf", cnf);
            var token = b64("{\"alg\":\"EdDSA\",\"typ\":\"at+jwt\"}".getBytes(StandardCharsets.UTF_8)) + "."
                    + b64(JSON.writeValueAsBytes(tamper.apply(claims))) + ".c2ln";
            answer(exchange, 200, JSON.writeValueAsString(Map.of("access_token", token,
                    "token_type", tokenType != null ? tokenType : type, "expires_in", expiresIn)),
                    dpop != null ? Map.of("DPoP-Nonce", nonce) : Map.of());
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    /** What a data plane saw of one call. */
    record Seen(String scheme, JsonNode claims, String proofJkt, String peerX5t, String nonce) {}

    /**
     * A data plane's check of a call: the token's confirmation against the proof's key on TLS, or
     * against the certificate on mTLS; a proof without the current nonce is refused
     * {@code use_dpop_nonce}, with the nonce. Answers {@code null} when admitted, else the refusal's code.
     */
    static final class Checker {
        final List<Seen> seen = new CopyOnWriteArrayList<>();
        volatile String nonce = "plane-nonce-1";
        /** Every proof refused with a fresh nonce, as a replica whose cache keeps filling. */
        volatile boolean refuseEveryProof;

        String check(String authorization, String dpop, String htu, X509Certificate peer) throws Exception {
            if (authorization == null) {
                seen.add(new Seen(null, null, null, null, null));
                return "unauthenticated";
            }
            String scheme = authorization.substring(0, authorization.indexOf(' '));
            String token = authorization.substring(scheme.length() + 1);
            JsonNode claims = part(token, 1);
            String peerX5t = peer == null ? null : x5t(peer);
            if (scheme.equals("DPoP")) {
                Proof proof = proof(dpop, "POST", htu, token);
                seen.add(new Seen(scheme, claims, proof.jkt(), peerX5t, proof.claims().path("nonce").asText(null)));
                if (refuseEveryProof) {
                    nonce = java.util.UUID.randomUUID().toString();
                    return Refusal.USE_DPOP_NONCE;
                }
                if (!nonce.equals(proof.claims().path("nonce").asText(null))) return Refusal.USE_DPOP_NONCE;
                assertEquals(proof.jkt(), claims.path("cnf").path("jkt").asText(), "cnf.jkt is the proof's key");
                return null;
            }
            assertEquals("Bearer", scheme);
            assertTrue(dpop == null, "no proof beside a bearer");
            seen.add(new Seen(scheme, claims, null, peerX5t, null));
            assertTrue(peer != null, "a bearer travels beside the certificate it is bound to");
            assertEquals(peerX5t, claims.path("cnf").path("x5t#S256").asText(), "cnf.x5t#S256");
            return null;
        }
    }

    /** A data plane over HTTPS: TLS, or mTLS when {@code mutual}. */
    static final class HttpPlane implements AutoCloseable {
        final HttpsServer server;
        final String endpoint;
        final Checker checker = new Checker();

        HttpPlane(Pki pki, boolean mutual, List<String> uris) throws Exception {
            server = https(pki, uris, mutual, false);
            server.createContext("/", exchange -> {
                try {
                    String htu = "https://localhost:" + server.getAddress().getPort() + exchange.getRequestURI().getPath();
                    String refused = checker.check(exchange.getRequestHeaders().getFirst("Authorization"),
                            exchange.getRequestHeaders().getFirst("DPoP"), htu,
                            peer(((HttpsExchange) exchange).getSSLSession()));
                    if (Refusal.USE_DPOP_NONCE.equals(refused)) {
                        answer(exchange, 401, "{\"code\":\"use_dpop_nonce\",\"message\":\"sign again\"}", Map.of(
                                "DPoP-Nonce", checker.nonce, "WWW-Authenticate", "DPoP error=\"use_dpop_nonce\""));
                    } else if (refused != null) {
                        answer(exchange, 401, "{\"code\":\"" + refused + "\",\"message\":\"no token\"}", Map.of());
                    } else {
                        answer(exchange, 200, "{\"decision\":true}", Map.of("DPoP-Nonce", checker.nonce));
                    }
                } catch (Exception | AssertionError failure) {
                    answer(exchange, 500, "{\"code\":\"internal\",\"message\":\"" + failure.getMessage().replace('"', '\'')
                            + "\"}", Map.of());
                }
            });
            server.start();
            endpoint = "https://localhost:" + server.getAddress().getPort();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    /** A data plane over gRPC on TLS, or mTLS when {@code mutual}. */
    static final class GrpcPlane implements AutoCloseable {
        static final Metadata.Key<String> AUTHORIZATION = Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
        static final Metadata.Key<String> DPOP = Metadata.Key.of("dpop", Metadata.ASCII_STRING_MARSHALLER);
        static final Metadata.Key<String> CODE = Metadata.Key.of("permguard-error-code", Metadata.ASCII_STRING_MARSHALLER);
        static final Metadata.Key<String> NONCE = Metadata.Key.of("dpop-nonce", Metadata.ASCII_STRING_MARSHALLER);
        final Server server;
        final String endpoint;
        final Checker checker = new Checker();

        GrpcPlane(Pki pki, boolean mutual) throws Exception {
            var credentials = TlsServerCredentials.newBuilder()
                    .keyManager(pki.serverKeys(List.of()))
                    .trustManager(pki.trustManagers())
                    .clientAuth(mutual ? TlsServerCredentials.ClientAuth.REQUIRE : TlsServerCredentials.ClientAuth.NONE)
                    .build();
            var service = new PolicyDecisionPointGrpc.PolicyDecisionPointImplBase() {
                @Override
                public void evaluate(EvaluateRequest request, StreamObserver<EvaluateResponse> observer) {
                    observer.onNext(EvaluateResponse.newBuilder().setDecision(true).build());
                    observer.onCompleted();
                }
            };
            server = Grpc.newServerBuilderForPort(0, credentials)
                    .addService(ServerInterceptors.intercept(service, new ServerInterceptor() {
                        @Override
                        public <Q, A> ServerCall.Listener<Q> interceptCall(ServerCall<Q, A> call, Metadata headers,
                                ServerCallHandler<Q, A> next) {
                            var session = call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION);
                            String htu = "https://localhost:" + server().getPort() + "/"
                                    + call.getMethodDescriptor().getFullMethodName();
                            String refused;
                            try {
                                refused = checker.check(headers.get(AUTHORIZATION), headers.get(DPOP), htu, peer(session));
                            } catch (Exception | AssertionError failure) {
                                call.close(Status.INTERNAL.withDescription(failure.getMessage()), new Metadata());
                                return new ServerCall.Listener<>() {};
                            }
                            if (refused != null) {
                                var trailers = new Metadata();
                                trailers.put(CODE, refused);
                                trailers.put(NONCE, checker.nonce);
                                call.close(Status.UNAUTHENTICATED.withDescription(refused), trailers);
                                return new ServerCall.Listener<>() {};
                            }
                            return Contexts.interceptCall(io.grpc.Context.current(), new io.grpc.ForwardingServerCall
                                    .SimpleForwardingServerCall<>(call) {
                                @Override
                                public void sendHeaders(Metadata answered) {
                                    answered.put(NONCE, checker.nonce);
                                    super.sendHeaders(answered);
                                }
                            }, headers, next);
                        }
                    }))
                    .build()
                    .start();
            endpoint = "grpcs://localhost:" + server.getPort();
        }

        private Server server() {
            return server;
        }

        @Override
        public void close() {
            server.shutdownNow();
        }
    }
}
