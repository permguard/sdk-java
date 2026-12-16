// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.protobuf.ByteString;
import com.permguard.internal.spiffe.SpiffeWorkloadAPIGrpc;
import com.permguard.internal.spiffe.X509SVID;
import com.permguard.internal.spiffe.X509SVIDRequest;
import com.permguard.internal.spiffe.X509SVIDResponse;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerInterceptors;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** SPIFFE: the X.509-SVID the Workload API gives is the credential, as a certificate from files is. */
class WorkloadApiTest {
    private static final String CHECKOUT = "spiffe://acme.com/ns/checkout/sa/checkout";
    private static final Pdp.EvaluateRequest ASK = Pdp.EvaluateRequest.builder("acme", "main").build();
    private static final Metadata.Key<String> SECURITY_HEADER =
            Metadata.Key.of("workload.spiffe.io", Metadata.ASCII_STRING_MARSHALLER);

    @TempDir
    Path directory;

    /** A Workload API that gives {@code svids} to a request with its security header, and refuses any other. */
    private static Server workloadApi(List<X509SVID> svids) throws Exception {
        var service = new SpiffeWorkloadAPIGrpc.SpiffeWorkloadAPIImplBase() {
            @Override
            public void fetchX509SVID(X509SVIDRequest request, StreamObserver<X509SVIDResponse> observer) {
                observer.onNext(X509SVIDResponse.newBuilder().addAllSvids(svids).build());
            }
        };
        return ServerBuilder.forPort(0).addService(ServerInterceptors.intercept(service, new ServerInterceptor() {
            @Override
            public <Q, A> ServerCall.Listener<Q> interceptCall(ServerCall<Q, A> call, Metadata headers,
                    ServerCallHandler<Q, A> next) {
                if (!"true".equals(headers.get(SECURITY_HEADER))) {
                    call.close(Status.INVALID_ARGUMENT.withDescription("security header missing"), new Metadata());
                    return new ServerCall.Listener<>() {};
                }
                return next.startCall(call, headers);
            }
        })).build().start();
    }

    private static X509SVID svid(Pki pki, String spiffeId) throws Exception {
        var keys = Pki.keys("EC");
        var certificate = pki.issue(keys, List.of(), List.of(spiffeId), 3600);
        var chain = new java.io.ByteArrayOutputStream();
        chain.writeBytes(certificate.getEncoded());
        chain.writeBytes(pki.ca.getEncoded());
        return X509SVID.newBuilder()
                .setSpiffeId(spiffeId)
                .setX509Svid(ByteString.copyFrom(chain.toByteArray()))
                .setX509SvidKey(ByteString.copyFrom(keys.getPrivate().getEncoded()))
                .setBundle(ByteString.copyFrom(pki.ca.getEncoded()))
                .build();
    }

    @Test
    void theSvidIsTheCredentialOnTlsAndMutualTls() throws Exception {
        var pki = new Pki();
        var ca = pki.caFile(directory);
        Server api = workloadApi(List.of(svid(pki, CHECKOUT)));
        try (var authority = new Fakes.Authority(pki); var tls = new Fakes.HttpPlane(pki, false, List.of());
                var mtls = new Fakes.GrpcPlane(pki, true)) {
            var options = Client.Options.builder()
                    .resource(Fakes.RESOURCE)
                    .credentials(Credentials.fromWorkloadApi("tcp://127.0.0.1:" + api.getPort(), null))
                    .platformEndpoint(authority.url)
                    .trustedCertificates(ca)
                    .build();
            for (var endpoint : List.of(tls.endpoint, mtls.endpoint)) {
                try (var client = new Client(endpoint, options)) {
                    assertTrue(client.evaluate(ASK).decision(), endpoint);
                }
            }
            assertEquals(CHECKOUT, authority.asks.get(0).get("client_id"), "the SVID's SPIFFE ID is its client_id");
            assertEquals("DPoP", tls.checker.seen.get(tls.checker.seen.size() - 1).scheme());
            var bound = mtls.checker.seen.get(0);
            assertEquals("Bearer", bound.scheme());
            assertEquals(bound.peerX5t(), bound.claims().path("cnf").path("x5t#S256").asText());
        } finally {
            api.shutdownNow();
        }
    }

    @Test
    void severalSvidsNeedTheOneNamed() throws Exception {
        var pki = new Pki();
        var other = "spiffe://acme.com/ns/checkout/sa/other";
        Server api = workloadApi(new ArrayList<>(List.of(svid(pki, other), svid(pki, CHECKOUT))));
        try {
            String socket = "tcp://127.0.0.1:" + api.getPort();
            var refusal = assertThrows(Refusal.class,
                    () -> new WorkloadApi(socket, null, java.time.Duration.ofSeconds(5)).current());
            assertEquals(Refusal.USAGE, refusal.code());
            assertEquals(CHECKOUT, new WorkloadApi(socket, CHECKOUT, java.time.Duration.ofSeconds(5)).current().clientId);
            assertEquals(Refusal.UNAUTHENTICATED, assertThrows(Refusal.class, () -> new WorkloadApi(socket,
                    "spiffe://acme.com/ns/none", java.time.Duration.ofSeconds(5)).current()).code());
        } finally {
            api.shutdownNow();
        }
        for (String socket : List.of("http://127.0.0.1:1", "unix://relative", "tcp://127.0.0.1")) {
            assertEquals(Refusal.USAGE, assertThrows(Refusal.class,
                    () -> new WorkloadApi(socket, null, java.time.Duration.ofSeconds(1)).current()).code(), socket);
        }
        assertEquals(Refusal.USAGE, assertThrows(Refusal.class,
                () -> Credentials.fromWorkloadApi("unix:///s", "acme.com/ns/checkout")).code());
    }
}
