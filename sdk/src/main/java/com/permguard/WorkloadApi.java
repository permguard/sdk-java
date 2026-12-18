// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import com.permguard.internal.spiffe.SpiffeWorkloadAPIGrpc;
import com.permguard.internal.spiffe.X509SVID;
import com.permguard.internal.spiffe.X509SVIDRequest;
import io.grpc.Context;
import io.grpc.Grpc;
import io.grpc.InsecureChannelCredentials;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.channel.epoll.Epoll;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollDomainSocketChannel;
import io.grpc.netty.shaded.io.netty.channel.epoll.EpollEventLoopGroup;
import io.grpc.netty.shaded.io.netty.channel.unix.DomainSocketAddress;
import io.grpc.stub.MetadataUtils;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * The SPIFFE Workload API, read for an X.509-SVID: {@code SpiffeWorkloadAPI/FetchX509SVID} with the
 * {@code workload.spiffe.io: true} metadata, over {@code unix://} and an absolute path (Linux) or
 * {@code tcp://} and an address with its port. The first message of the stream holds every SVID the
 * workload is entitled to; the SDK takes the one its SPIFFE ID names, or the only one. An SVID is
 * held until half its validity has passed, as SPIRE rotates it, then read anew: a new SVID is a new
 * attestation, so a new token and a new connection. Only the X.509-SVID is read: a JWT-SVID is a
 * bearer, refused for workloads.
 */
final class WorkloadApi implements Attestation.Source {
    private static final Metadata.Key<String> SECURITY_HEADER =
            Metadata.Key.of("workload.spiffe.io", Metadata.ASCII_STRING_MARSHALLER);

    private final String socket;
    private final String spiffeId;
    private final Duration timeout;
    private Attestation held;

    WorkloadApi(String socket, String spiffeId, Duration timeout) {
        this.socket = socket;
        this.spiffeId = spiffeId;
        this.timeout = timeout;
    }

    @Override
    public synchronized Attestation current() {
        long now = System.currentTimeMillis() / 1000;
        if (held != null && now < held.notBefore + (held.notAfter - held.notBefore) / 2) return held;
        Attestation fetched = fetch();
        held = fetched.same(held) ? held : fetched;
        return held;
    }

    private Attestation fetch() {
        var events = socket.startsWith("unix:") && Epoll.isAvailable() ? new EpollEventLoopGroup(1) : null;
        ManagedChannel channel = channel(socket, events);
        var metadata = new Metadata();
        metadata.put(SECURITY_HEADER, "true");
        var stub = SpiffeWorkloadAPIGrpc.newBlockingStub(channel)
                .withInterceptors(MetadataUtils.newAttachHeadersInterceptor(metadata));
        Context.CancellableContext call = Context.current().withCancellation();
        Context previous = call.attach();
        try {
            var answers = stub.withDeadlineAfter(timeout.toMillis(), TimeUnit.MILLISECONDS)
                    .fetchX509SVID(X509SVIDRequest.getDefaultInstance());
            if (!answers.hasNext()) throw Refusal.unauthenticated("the Workload API at " + socket + " gave no SVID");
            return choose(answers.next().getSvidsList());
        } catch (StatusRuntimeException exception) {
            throw Refusal.connectFailed("the SPIFFE Workload API at " + socket, exception);
        } finally {
            call.detach(previous);
            call.cancel(null);
            channel.shutdownNow();
            if (events != null) events.shutdownGracefully(0, 0, TimeUnit.MILLISECONDS);
        }
    }

    private Attestation choose(java.util.List<X509SVID> svids) {
        X509SVID chosen = null;
        if (spiffeId == null) {
            if (svids.size() != 1) {
                throw Refusal.usage("the Workload API at " + socket + " gives " + svids.size()
                        + " SVIDs: name the one to use with Credentials.fromSpiffe(socket, spiffeId)");
            }
            chosen = svids.get(0);
        } else {
            for (X509SVID svid : svids) {
                if (svid.getSpiffeId().equals(spiffeId)) chosen = svid;
            }
            if (chosen == null) throw Refusal.unauthenticated("the Workload API at " + socket + " gives no SVID " + spiffeId);
        }
        var chain = Attestation.certificates(chosen.getX509Svid().toByteArray());
        if (chain.length == 0) throw Refusal.unauthenticated("the SVID " + chosen.getSpiffeId() + " holds no certificate");
        var key = Attestation.privateKeyDer(chosen.getX509SvidKey().toByteArray(), chain[0]);
        var attestation = Attestation.of(chain, key, "spiffe://");
        if (!attestation.clientId.equals(chosen.getSpiffeId())) {
            throw Refusal.unauthenticated("the SVID's certificate names " + attestation.clientId + ", not "
                    + chosen.getSpiffeId());
        }
        return attestation;
    }

    /** A channel to the Workload API at {@code socket}, a {@code unix://} one on {@code events}. */
    static ManagedChannel channel(String socket, EpollEventLoopGroup events) {
        URI uri;
        try {
            uri = URI.create(socket);
        } catch (IllegalArgumentException exception) {
            throw Refusal.usage("the Workload API is unix:///<path> or tcp://<address>:<port>, not " + socket);
        }
        if ("unix".equals(uri.getScheme()) && uri.getPath() != null && uri.getPath().startsWith("/")
                && uri.getHost() == null) {
            if (events == null) {
                throw Refusal.usage("a unix:// Workload API is read on Linux only; use tcp://<address>:<port> here");
            }
            return NettyChannelBuilder.forAddress(new DomainSocketAddress(uri.getPath()))
                    .eventLoopGroup(events)
                    .channelType(EpollDomainSocketChannel.class)
                    .usePlaintext()
                    .build();
        }
        if ("tcp".equals(uri.getScheme()) && uri.getHost() != null && uri.getPort() > 0
                && (uri.getPath() == null || uri.getPath().isEmpty())) {
            return Grpc.newChannelBuilderForAddress(uri.getHost(), uri.getPort(), InsecureChannelCredentials.create())
                    .proxyDetector(address -> null)
                    .build();
        }
        throw Refusal.usage("the Workload API is unix:///<path> or tcp://<address>:<port>, not " + socket);
    }
}
