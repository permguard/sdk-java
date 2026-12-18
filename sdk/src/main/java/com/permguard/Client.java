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
 * <p>With {@link Credentials} the client asks for its own token, toward the data plane's identifier,
 * its {@code resource}, at the Authority Plane the Platform Plane names
 * ({@code PERMGUARD_PLATFORM_ENDPOINT}), and renews it before it expires:
 *
 * <pre>{@code
 * var options = Client.Options.builder()
 *         .resource("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01")
 *         .credentials(Credentials.fromEnv())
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
        Credentials credentials = options.credentials;
        if (credentials != null && credentials.kind == Credentials.Kind.TOKEN) {
            if (resource == null) {
                throw Refusal.usage("a given token is a bearer for one data plane: resource names it, and the "
                        + "token's audience is checked against it before it is sent");
            }
            checkGivenToken(credentials.token, Identifier.parse(resource).toString());
        }
        Platform platform = null;
        if (credentials != null && credentials.kind != Credentials.Kind.TOKEN) {
            if (resource == null) {
                throw Refusal.usage("a client that obtains its token names the data plane's identifier: resource");
            }
            String platformEndpoint = options.platformEndpoint != null
                    ? options.platformEndpoint : System.getenv(PLATFORM_ENDPOINT);
            if (platformEndpoint == null || platformEndpoint.isBlank()) {
                throw Refusal.usage("a client that obtains its token reads its Authority Plane at the Platform Plane: "
                        + PLATFORM_ENDPOINT + " or platformEndpoint");
            }
            URI platformUri;
            try {
                platformUri = URI.create(platformEndpoint);
            } catch (IllegalArgumentException exception) {
                throw Refusal.usage("the Platform Plane's endpoint is https://<host>[:<port>], not " + platformEndpoint);
            }
            platform = new Platform(platformUri, trust, timeout);
        }
        int port = uri.getPort() >= 0 ? uri.getPort() : 443;
        return new Session(uri, port, resource, credentials, trust, planeTrust, platform, timeout);
    }

    /**
     * Refuses a given token that is not an access key's bearer for {@code resource}: an access token
     * ({@code typ} {@code at+jwt}), bound to no key (no {@code cnf}), whose {@code aud} is the
     * resource; refused before anything is sent, as in every Permguard SDK.
     */
    private static void checkGivenToken(String token, String resource) {
        String[] parts = token.split("\\.", -1);
        com.fasterxml.jackson.databind.JsonNode header;
        com.fasterxml.jackson.databind.JsonNode claims;
        try {
            var json = new com.fasterxml.jackson.databind.ObjectMapper();
            if (parts.length != 3) throw new IllegalArgumentException("not a JWT");
            header = json.readTree(java.util.Base64.getUrlDecoder().decode(parts[0]));
            claims = json.readTree(java.util.Base64.getUrlDecoder().decode(parts[1]));
        } catch (java.io.IOException | IllegalArgumentException exception) {
            throw Refusal.usage("the token given is not an access token, a JWT of `typ` at+jwt");
        }
        if (header == null || claims == null || !"at+jwt".equals(header.path("typ").asText(""))) {
            throw Refusal.usage("the token given is not an access token, a JWT of `typ` at+jwt");
        }
        if (claims.has("cnf")) {
            throw Refusal.usage("the token given is bound to a key (`cnf`): only an access key's bearer is given; "
                    + "a credential with a key gets its own tokens");
        }
        if (!resource.equals(claims.path("aud").asText(null))) {
            throw Refusal.usage("the token given is not for " + resource + ": its `aud` names another destination");
        }
    }

    /** A plaintext endpoint carries no credential: a token is never sent in clear. */
    private static Session plaintext(Options options) {
        if (options.credentials != null || options.expectIdentifier || options.caFile != null) {
            throw Refusal.usage("credentials, caFile and expectIdentifier are for https:// and "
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
        final Credentials credentials;
        final String platformEndpoint;
        final Path caFile;
        final boolean expectIdentifier;

        private Options(Builder builder) {
            this.timeout = builder.timeout;
            this.headers = Map.copyOf(builder.headers);
            this.resource = builder.resource;
            this.credentials = builder.credentials;
            this.platformEndpoint = builder.platformEndpoint;
            this.caFile = builder.caFile;
            this.expectIdentifier = builder.expectIdentifier;
        }

        public static Builder builder() { return new Builder(); }

        public static final class Builder {
            private Duration timeout = Duration.ofSeconds(5);
            private final Map<String, String> headers = new LinkedHashMap<>();
            private String resource;
            private Credentials credentials;
            private String platformEndpoint;
            private Path caFile;
            private boolean expectIdentifier;

            public Builder timeout(Duration value) { timeout = positive(value, "timeout"); return this; }
            /**
             * A static header, also sent as gRPC metadata. A name the transports cannot carry alike
             * is refused here, the same for both (BUG-0316): one the SDK sets itself
             * ({@code content-type}, {@code accept}, and {@code authorization} and {@code dpop},
             * which {@link #credentials} sets), one a transport owns ({@code host},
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
                            + "or is binary gRPC metadata; a token is given with credentials");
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
            /** What the client proves who it is with; none for a listener that needs no token. */
            public Builder credentials(Credentials value) { credentials = Objects.requireNonNull(value); return this; }
            /** The Platform Plane's address, in place of {@value Client#PLATFORM_ENDPOINT}. */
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
