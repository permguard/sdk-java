// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.permguard.internal.grpc.v1.GetConfigurationRequest;
import com.permguard.internal.grpc.v1.PolicyDecisionPointGrpc;
import io.grpc.ChannelCredentials;
import io.grpc.Grpc;
import io.grpc.InsecureChannelCredentials;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.TlsChannelCredentials;
import io.grpc.stub.MetadataUtils;
import java.net.URI;
import java.time.Duration;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

final class GrpcTransport implements Client.Transport {
    private static final Metadata.Key<String> ERROR_CLASS =
            Metadata.Key.of("permguard-error-class", Metadata.ASCII_STRING_MARSHALLER);
    private static final Metadata.Key<String> ERROR_CODE =
            Metadata.Key.of("permguard-error-code", Metadata.ASCII_STRING_MARSHALLER);
    private static final Metadata.Key<String> DPOP_NONCE =
            Metadata.Key.of("dpop-nonce", Metadata.ASCII_STRING_MARSHALLER);

    private final URI endpoint;
    private final boolean secure;
    private final int port;
    private final Metadata headers;
    private final Session session;
    private final PdpMapper mapper;
    private ManagedChannel channel;
    private Session.Wire channelWire;
    /** The channel's last {@code dpop-nonce}: a channel stays on one replica, so it pays the nonce once. */
    private String nonce;

    GrpcTransport(URI endpoint, Client.Options options, Session session) {
        HttpTransport.validateEndpoint(endpoint, "gRPC");
        this.endpoint = endpoint;
        this.secure = endpoint.getScheme().equalsIgnoreCase("grpcs");
        this.port = effectivePort(endpoint, secure);
        this.session = session;
        this.headers = new Metadata();
        options.headers.forEach((name, value) -> headers.put(
                Metadata.Key.of(name.toLowerCase(Locale.ROOT), Metadata.ASCII_STRING_MARSHALLER), value));
        this.mapper = new PdpMapper(new ObjectMapper());
    }

    @Override
    public Pdp.EvaluateResponse evaluate(
            Pdp.EvaluateRequest request, boolean many, Duration timeout) {
        var wire = mapper.request(request);
        var method = many ? PolicyDecisionPointGrpc.getEvaluateManyMethod() : PolicyDecisionPointGrpc.getEvaluateMethod();
        return mapper.response(call(method.getFullMethodName(), timeout, true,
                stub -> many ? stub.evaluateMany(wire) : stub.evaluate(wire)));
    }

    @Override
    public Pdp.Configuration getConfiguration(Duration timeout) {
        // Discovery asks no credential.
        return mapper.configuration(call(PolicyDecisionPointGrpc.getGetConfigurationMethod().getFullMethodName(),
                timeout, false, stub -> stub.getConfiguration(GetConfigurationRequest.getDefaultInstance())));
    }

    /**
     * One call, with the credential's token when {@code authorized}. A {@code use_dpop_nonce}
     * refusal is signed again with the replica's new nonce, once: a second refusal is the answer.
     */
    private <T> T call(String method, Duration timeout, boolean authorized,
            Function<PolicyDecisionPointGrpc.PolicyDecisionPointBlockingStub, T> rpc) {
        Session.Wire wire = secure ? session.wire() : null;
        ManagedChannel current = channel(wire);
        String proofNonce = nonce();
        String htu = htu(endpoint, method);
        for (int attempt = 0; ; attempt++) {
            var metadata = new Metadata();
            metadata.merge(headers);
            if (authorized && session != null) {
                session.headers(wire, "POST", htu, proofNonce).forEach((name, value) ->
                        metadata.put(Metadata.Key.of(name, Metadata.ASCII_STRING_MARSHALLER), value));
            }
            var answered = new AtomicReference<Metadata>();
            var trailers = new AtomicReference<Metadata>();
            var stub = PolicyDecisionPointGrpc.newBlockingStub(current)
                    .withInterceptors(MetadataUtils.newAttachHeadersInterceptor(metadata),
                            MetadataUtils.newCaptureMetadataInterceptor(answered, trailers))
                    .withDeadlineAfter(timeout.toMillis(), TimeUnit.MILLISECONDS);
            try {
                T response = rpc.apply(stub);
                keepNonce(answered.get());
                return response;
            } catch (StatusRuntimeException exception) {
                Metadata refused = exception.getTrailers();
                keepNonce(answered.get());
                keepNonce(refused);
                String given = refused == null ? null : refused.get(DPOP_NONCE);
                boolean useNonce = refused != null && Refusal.USE_DPOP_NONCE.equals(refused.get(ERROR_CODE))
                        && given != null;
                if (useNonce && attempt == 0 && authorized && session != null) {
                    proofNonce = given;
                    continue;
                }
                if (exception.getStatus().getCode() == Status.Code.UNAUTHENTICATED && session != null) {
                    session.forget();
                }
                throw refusal(exception);
            }
        }
    }

    /** The channel of {@code wire}'s TLS: a new certificate or SVID is a new channel, so a new connection. */
    private synchronized ManagedChannel channel(Session.Wire wire) {
        if (channel == null || wire != channelWire) {
            if (channel != null) channel.shutdown();
            ChannelCredentials credentials = wire == null
                    ? InsecureChannelCredentials.create()
                    : TlsChannelCredentials.newBuilder().keyManager(wire.keys()).trustManager(wire.trust()).build();
            // The channel connects to the data plane itself: no proxy of the environment.
            channel = Grpc.newChannelBuilderForAddress(endpoint.getHost(), port, credentials)
                    .proxyDetector(address -> null)
                    .build();
            channelWire = wire;
            nonce = null;
        }
        return channel;
    }

    private synchronized String nonce() { return nonce; }

    private synchronized void keepNonce(Metadata metadata) {
        String given = metadata == null ? null : metadata.get(DPOP_NONCE);
        if (given != null) nonce = given;
    }

    @Override
    public synchronized void close() {
        if (channel != null) channel.shutdownNow();
    }

    private RuntimeException refusal(StatusRuntimeException exception) {
        Metadata metadata = exception.getTrailers();
        Status.Code status = exception.getStatus().getCode();
        String errorClass = metadata == null ? null : metadata.get(ERROR_CLASS);
        String code = metadata == null ? null : metadata.get(ERROR_CODE);
        // What the client's own gRPC library reported, not the data plane: the call's deadline, a
        // data plane it could not reach, a cancellation, as the HTTP transport reports them
        // (BUG-0284). A status the data plane sent carries its own code.
        if (code == null) {
            switch (status) {
                case DEADLINE_EXCEEDED -> {
                    return Refusal.timeout(exception);
                }
                case UNAVAILABLE -> {
                    return Refusal.connectFailed(exception);
                }
                case CANCELLED -> {
                    return new IllegalStateException("call Permguard gRPC endpoint: cancelled", exception);
                }
                default -> {
                }
            }
        }
        if (errorClass == null) errorClass = grpcClass(status);
        if (code == null) code = status.name().toLowerCase(Locale.ROOT);
        String message = exception.getStatus().getDescription();
        if (message == null || message.isBlank()) message = exception.getMessage();
        return new Refusal(errorClass, code, message, null, status, exception);
    }

    /**
     * The URL a call of {@code method}, {@code <service>/<method>}, names in its DPoP proof, the
     * Planes' gRPC profile of RFC 9449: {@code https://<host>:<port>/<service>/<method>}.
     */
    static String htu(URI endpoint, String method) {
        int port = effectivePort(endpoint, endpoint.getScheme().equalsIgnoreCase("grpcs"));
        return "https://" + endpoint.getHost() + (port == 443 ? "" : ":" + port) + "/" + method;
    }

    private static int effectivePort(URI endpoint, boolean secure) {
        return endpoint.getPort() >= 0 ? endpoint.getPort() : secure ? 443 : 80;
    }

    private static String grpcClass(Status.Code status) {
        return switch (status) {
            case INVALID_ARGUMENT, OUT_OF_RANGE -> "validation";
            case FAILED_PRECONDITION, ALREADY_EXISTS, ABORTED -> "conflict";
            case UNAUTHENTICATED, PERMISSION_DENIED -> "authorization";
            case NOT_FOUND -> "not_found";
            case UNAVAILABLE, DEADLINE_EXCEEDED -> "unavailable";
            default -> "internal";
        };
    }
}
