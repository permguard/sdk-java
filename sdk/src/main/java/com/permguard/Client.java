// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import javax.net.ssl.X509TrustManager;

/**
 * A reusable synchronous client for the Permguard native PDP v1 interface of one data plane.
 *
 * <p>With a {@link Credential} the client asks it for a token toward the data plane's identifier,
 * its {@code resource}, bound as the listener asks; a built-in credential gets it at the Authority
 * Plane the Platform Plane names ({@code PERMGUARD_PLATFORM_ENDPOINT}), and the client renews it before
 * it expires:
 *
 * <pre>{@code
 * var options = Client.Options.builder()
 *         .resource("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01")
 *         .credential(Credential.fromEnv())
 *         .build();
 * try (var client = new Client("grpcs://dp-01.billing.acme.internal:7443", options)) {
 *     var response = client.evaluate(request);
 * }
 * }</pre>
 */
public final class Client implements AutoCloseable {
    /** The Platform Plane's address, where the client reads its Authority Plane's. */
    public static final String PLATFORM_ENDPOINT = "PERMGUARD_PLATFORM_ENDPOINT";

    private final Transport transport;
    private final Duration timeout;

    public Client(String endpoint) {
        this(endpoint, Options.builder().build());
    }

    public Client(String endpoint, Options options) {
        Objects.requireNonNull(endpoint, "endpoint");
        Objects.requireNonNull(options, "options");
        URI uri = URI.create(endpoint);
        // An endpoint names its scheme: `//host:port` has none, and is refused here, not with a
        // NullPointerException (BUG-0316).
        if (uri.getScheme() == null) {
            throw new IllegalArgumentException(
                    "Permguard endpoint requires a scheme: http://, https://, grpc:// or grpcs://");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalArgumentException("Permguard endpoint requires a host");
        }
        this.timeout = positive(options.timeout, "timeout");
        String scheme = uri.getScheme().toLowerCase(java.util.Locale.ROOT);
        boolean tls = scheme.equals("https") || scheme.equals("grpcs");
        if (!tls && !scheme.equals("http") && !scheme.equals("grpc")) {
            throw new IllegalArgumentException("unsupported Permguard endpoint scheme " + uri.getScheme());
        }
        Session session = tls ? session(uri, options) : plaintext(options);
        this.transport = scheme.startsWith("http")
                ? new HttpTransport(uri, options, session)
                : new GrpcTransport(uri, options, session);
    }

    /** The session of a TLS endpoint: its trust, and the credential when there is one. */
    private Session session(URI uri, Options options) {
        X509TrustManager trust = options.caFile == null
                ? Tls.defaultTrust() : Tls.trust(options.caFile);
        String resource = options.resource;
        if (resource != null) {
            Identifier identifier = Identifier.parse(resource);
            if (!identifier.kind().equals("data-plane")) {
                throw new Refusal("validation", Refusal.INVALID_ARGUMENT,
                        resource + ": a client asks a data plane, whose identifier is the resource", null, null, null);
            }
        }
        X509TrustManager planeTrust = trust;
        if (options.expectIdentifier) {
            if (resource == null) throw Refusal.usage("expectIdentifier needs the data plane's identifier: resource");
            planeTrust = Tls.expecting(trust, resource);
        }
        Credential credential = options.credential;
        if (credential != null && resource == null) {
            throw Refusal.usage("a client with a credential names the data plane's identifier, the destination of its "
                    + "tokens: resource");
        }
        Platform platform = null;
        String platformEndpoint = options.platformEndpoint != null
                ? options.platformEndpoint : System.getenv(PLATFORM_ENDPOINT);
        if (credential != null && platformEndpoint != null && !platformEndpoint.isBlank()) {
            URI platformUri;
            try {
                platformUri = URI.create(platformEndpoint);
            } catch (IllegalArgumentException exception) {
                throw Refusal.usage("the Platform Plane's endpoint is https://<host>[:<port>], not " + platformEndpoint);
            }
            platform = new Platform(platformUri, trust, timeout);
        }
        int port = uri.getPort() >= 0 ? uri.getPort() : 443;
        return new Session(uri, port, resource, credential, trust, planeTrust, platform, timeout);
    }

    /** A plaintext endpoint carries no credential: a token is never sent in clear. */
    private static Session plaintext(Options options) {
        if (options.credential != null || options.expectIdentifier || options.caFile != null) {
            throw Refusal.usage("credential, caFile and expectIdentifier are for https:// and "
                    + "grpcs:// endpoints: a token is never sent in clear");
        }
        return null;
    }

    public Pdp.EvaluateResponse evaluate(Pdp.EvaluateRequest request) {
        return evaluate(request, timeout);
    }

    public Pdp.EvaluateResponse evaluate(Pdp.EvaluateRequest request, Duration callTimeout) {
        Values.check(Objects.requireNonNull(request, "request"));
        return transport.evaluate(request, false, positive(callTimeout, "timeout"));
    }

    public Pdp.EvaluateResponse evaluateMany(Pdp.EvaluateRequest request) {
        return evaluateMany(request, timeout);
    }

    public Pdp.EvaluateResponse evaluateMany(Pdp.EvaluateRequest request, Duration callTimeout) {
        Values.check(Objects.requireNonNull(request, "request"));
        return transport.evaluate(request, true, positive(callTimeout, "timeout"));
    }

    public Pdp.Configuration getConfiguration() {
        return getConfiguration(timeout);
    }

    public Pdp.Configuration getConfiguration(Duration callTimeout) {
        return transport.getConfiguration(positive(callTimeout, "timeout"));
    }

    @Override
    public void close() {
        transport.close();
    }

    private static Duration positive(Duration value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isZero() || value.isNegative()) {
            throw new IllegalArgumentException(name + " must be greater than zero");
        }
        return value;
    }

    public static final class Options {
        final Duration timeout;
        final Map<String, String> headers;
        final String resource;
        final Credential credential;
        final String platformEndpoint;
        final Path caFile;
        final boolean expectIdentifier;

        private Options(Builder builder) {
            this.timeout = builder.timeout;
            this.headers = Map.copyOf(builder.headers);
            this.resource = builder.resource;
            this.credential = builder.credential;
            this.platformEndpoint = builder.platformEndpoint;
            this.caFile = builder.caFile;
            this.expectIdentifier = builder.expectIdentifier;
        }

        public static Builder builder() { return new Builder(); }

        public static final class Builder {
            private Duration timeout = Duration.ofSeconds(5);
            private final Map<String, String> headers = new LinkedHashMap<>();
            private String resource;
            private Credential credential;
            private String platformEndpoint;
            private Path caFile;
            private boolean expectIdentifier;

            public Builder timeout(Duration value) { timeout = positive(value, "timeout"); return this; }
            /**
             * A static header, also sent as gRPC metadata. A name the transports cannot carry alike
             * is refused here, the same for both (BUG-0316): one the SDK sets itself
             * ({@code content-type}, {@code accept}, and {@code authorization} and {@code dpop},
             * which {@link #credential} sets), one a transport owns ({@code host},
             * {@code content-length}, {@code te}, {@code grpc-*}), a binary gRPC one
             * ({@code *-bin}), or one that is not an HTTP token.
             */
            public Builder header(String name, String value) {
                Objects.requireNonNull(name, "name");
                Objects.requireNonNull(value, "value");
                String lower = name.toLowerCase(java.util.Locale.ROOT);
                if (!lower.matches("[a-z0-9!#$%&'*+.^_`|~-]+")) {
                    throw new IllegalArgumentException("header name `" + name + "` is not an HTTP token");
                }
                if (java.util.Set.of("content-type", "accept", "host", "content-length", "te",
                                "connection", "transfer-encoding", "authorization", "dpop").contains(lower)
                        || lower.startsWith("grpc-")
                        || lower.endsWith("-bin")) {
                    throw new IllegalArgumentException("header `" + name + "` is set by the SDK or its transport, "
                            + "or is binary gRPC metadata; a token is given with a credential");
                }
                if (!value.chars().allMatch(c -> c >= 0x20 && c < 0x7f)) {
                    throw new IllegalArgumentException("header `" + name + "` has a value that is not printable ASCII");
                }
                headers.put(lower, value);
                return this;
            }
            /**
             * The data plane's identifier, {@code permguard://…/data-plane/<name>}: the destination
             * its token is asked for. The SDK never takes it from what the server says.
             */
            public Builder resource(String identifier) { resource = Objects.requireNonNull(identifier); return this; }
            /** What the client proves itself with; none for a listener that needs no token. */
            public Builder credential(Credential value) { credential = Objects.requireNonNull(value); return this; }
            /**
             * The Platform Plane's address, in place of {@value Client#PLATFORM_ENDPOINT}: where a
             * credential's {@link TokenRequest#endpoint()} reads the Authority Plane.
             */
            public Builder platformEndpoint(String url) { platformEndpoint = Objects.requireNonNull(url); return this; }
            /**
             * A PEM file of the authorities every server the client reaches is trusted under, read
             * when the client is built, in place of the JDK's: the data plane, the Platform Plane and
             * the Authority Plane.
             */
            public Builder caFile(Path pem) { caFile = Objects.requireNonNull(pem); return this; }
            /**
             * Trust the data plane only when its certificate's URI SAN is the {@link #resource}, so a
             * decision is proved to come from that Plane ({@code expect_identifier}).
             */
            public Builder expectIdentifier(boolean value) { expectIdentifier = value; return this; }
            public Options build() { return new Options(this); }
        }
    }

    interface Transport {
        Pdp.EvaluateResponse evaluate(Pdp.EvaluateRequest request, boolean many, Duration timeout);
        Pdp.Configuration getConfiguration(Duration timeout);
        void close();
    }
}
