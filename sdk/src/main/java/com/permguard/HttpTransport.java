// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.PropertyNamingStrategies;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpTimeoutException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

final class HttpTransport implements Client.Transport {
    private static final String EVALUATION_PATH = "/access/v1/evaluation";
    private static final String EVALUATIONS_PATH = "/access/v1/evaluations";
    private static final String CONFIGURATION_PATH = "/.well-known/permguard-pdp-v1-configuration";
    private static final int MAX_RESPONSE_BYTES = 16 << 20;

    private final URI base;
    private final Map<String, String> headers;
    private final ObjectMapper json;
    private final Session session;
    private HttpClient client;
    private Session.Wire clientWire;
    /**
     * The last {@code DPoP-Nonce} of the client's connection, signed into the next proof. The
     * client speaks HTTP/2, one connection to the data plane that every call and its retry share,
     * so the nonce is the connection's as far as the JDK lets a client tell (D-WP27-3).
     */
    private String nonce;

    HttpTransport(URI endpoint, Client.Options options, Session session) {
        validateEndpoint(endpoint, "HTTP");
        this.base = base(endpoint);
        this.headers = options.headers;
        this.session = session;
        // A member the SDK does not know is ignored, as protobuf ignores an unknown field: the
        // data plane adds to its answers (BUG-0273). An absent property is left out of a
        // request, but a null inside the context is sent as gRPC sends it (BUG-0308).
        this.json = new ObjectMapper()
                .setPropertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
                .setDefaultPropertyInclusion(JsonInclude.Value.construct(
                        JsonInclude.Include.NON_NULL, JsonInclude.Include.ALWAYS));
    }

    @Override
    public Pdp.EvaluateResponse evaluate(
            Pdp.EvaluateRequest request, boolean many, Duration timeout) {
        try {
            byte[] body = json.writeValueAsBytes(request);
            return call(
                    "POST",
                    many ? EVALUATIONS_PATH : EVALUATION_PATH,
                    body,
                    timeout,
                    Pdp.EvaluateResponse.class,
                    true);
        } catch (IOException exception) {
            throw new IllegalStateException("encode Permguard evaluation request", exception);
        }
    }

    @Override
    public Pdp.Configuration getConfiguration(Duration timeout) {
        // Discovery asks no credential.
        return call("GET", CONFIGURATION_PATH, null, timeout, Pdp.Configuration.class, false);
    }

    @Override
    public void close() {
        // java.net.http.HttpClient owns no closeable resource before Java 21.
    }

    /**
     * One call, with the credential's token when {@code authorized}. A {@code use_dpop_nonce}
     * refusal is signed again with the listener's new nonce, once: a second refusal is the answer.
     */
    private <T> T call(String method, String path, byte[] body, Duration timeout, Class<T> responseType,
            boolean authorized) {
        URI url = url(base, path);
        Session.Wire wire = base.getScheme().equalsIgnoreCase("https") ? session.wire() : null;
        HttpClient http = client(wire);
        String proofNonce = nonce();
        try {
            for (int attempt = 0; ; attempt++) {
                var builder = HttpRequest.newBuilder(url)
                        .timeout(timeout)
                        .header("Accept", "application/json");
                headers.forEach(builder::header);
                if (authorized && session != null) {
                    session.headers(wire, method, url.toString(), proofNonce).forEach(builder::header);
                }
                if (body == null) {
                    builder.method(method, HttpRequest.BodyPublishers.noBody());
                } else {
                    builder.header("Content-Type", "application/json")
                            .method(method, HttpRequest.BodyPublishers.ofByteArray(body));
                }
                var response = http.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
                byte[] payload;
                try (InputStream stream = response.body()) {
                    payload = stream.readNBytes(MAX_RESPONSE_BYTES + 1);
                }
                if (payload.length > MAX_RESPONSE_BYTES) {
                    throw Refusal.malformed("the data plane's answer exceeds " + MAX_RESPONSE_BYTES + " bytes", null);
                }
                String given = response.headers().firstValue("DPoP-Nonce").orElse(null);
                if (given != null) nonce(given);
                if (response.statusCode() >= 200 && response.statusCode() < 300) {
                    try {
                        return json.readValue(payload, responseType);
                    } catch (IOException exception) {
                        // Not a transport failure: the answer did not decode (BUG-0273).
                        throw Refusal.malformed("the data plane's answer does not read: " + exception.getMessage(),
                                exception);
                    }
                }
                Refusal refusal = refusal(response.statusCode(), payload);
                boolean useNonce = response.statusCode() == 401 && given != null
                        && (Refusal.USE_DPOP_NONCE.equals(refusal.code())
                                || response.headers().allValues("WWW-Authenticate").stream()
                                        .anyMatch(value -> value.contains("use_dpop_nonce")));
                if (useNonce && attempt == 0 && authorized && session != null) {
                    proofNonce = given;
                    continue;
                }
                if (response.statusCode() == 401 && session != null) session.forget();
                throw refusal;
            }
        } catch (InterruptedException exception) {
            // The caller's own interruption is not a refusal (BUG-0284).
            Thread.currentThread().interrupt();
            throw new IllegalStateException("call Permguard HTTP endpoint: interrupted", exception);
        } catch (HttpTimeoutException exception) {
            throw Refusal.timeout(exception);
        } catch (IOException exception) {
            // An answer the data plane never gave: a refused, reset or closed connection, a name
            // that does not resolve, a TLS handshake that fails, as gRPC reports them (BUG-0284).
            throw Refusal.connectFailed(exception);
        }
    }

    /** The HTTP client of {@code wire}'s TLS: a new certificate or SVID is a new client, so a new connection. */
    private synchronized HttpClient client(Session.Wire wire) {
        if (client == null || wire != clientWire) {
            client = Tls.http(wire == null ? null : wire.context());
            clientWire = wire;
            nonce = null;
        }
        return client;
    }

    private synchronized String nonce() { return nonce; }

    private synchronized void nonce(String value) { nonce = value; }

    private Refusal refusal(int status, byte[] payload) {
        Map<String, Object> error;
        try {
            error = json.readValue(payload, new TypeReference<>() {});
        } catch (IOException exception) {
            error = Map.of();
        }
        return new Refusal(
                text(error.get("class"), httpClass(status)),
                text(error.get("code"), "http_status"),
                text(error.get("message"), "HTTP status " + status),
                status,
                null,
                null);
    }

    private static String text(Object value, String fallback) {
        return value instanceof String text && !text.isBlank() ? text : fallback;
    }

    private static String httpClass(int status) {
        if (status == 400 || status == 422) return "validation";
        if (status == 409) return "conflict";
        if (status == 401 || status == 403) return "authorization";
        if (status == 404) return "not_found";
        if (status == 503 || status == 504) return "unavailable";
        return "internal";
    }

    /**
     * Where an HTTP endpoint's calls go: its scheme, its host and port, and the path a gateway serves
     * the data plane under, written without its trailing {@code /}.
     */
    static URI base(URI endpoint) {
        String path = endpoint.getRawPath() == null ? "" : endpoint.getRawPath().replaceAll("/+$", "");
        return URI.create(endpoint.getScheme() + "://" + endpoint.getRawAuthority() + path);
    }

    /** The URL of the operation at {@code path} below {@code base}: the one its DPoP proof's {@code htu} names. */
    static URI url(URI base, String path) {
        return URI.create(base + path);
    }

    /**
     * An endpoint names no credentials, query or fragment; an HTTP endpoint may name a path, where a
     * gateway serves the data plane, a gRPC endpoint none.
     */
    static void validateEndpoint(URI endpoint, String transport) {
        String path = endpoint.getPath();
        boolean named = path != null && !path.isEmpty() && !path.equals("/");
        if ((named && transport.equals("gRPC"))
                || endpoint.getQuery() != null
                || endpoint.getFragment() != null
                || endpoint.getUserInfo() != null) {
            throw new IllegalArgumentException(transport + " Permguard endpoint must not contain credentials, "
                    + (transport.equals("gRPC") ? "a path, " : "") + "query, or fragment");
        }
    }
}
