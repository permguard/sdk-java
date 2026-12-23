// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import javax.net.ssl.X509TrustManager;

/**
 * The Platform Plane, where a client learns which Authority Plane the partition uses: its address and
 * the issuer its tokens carry, read from {@code /.well-known/permguard-platform} once at the first
 * call and again every {@code platform.refresh}, five minutes. The Platform Plane is trusted by its
 * DNS name, as every server an application reaches. The client checks of the document what the
 * specification asks a client, the same in every Permguard SDK: its {@code version}, 1, its {@code org}
 * and {@code partition}, and the Authority Plane's {@code identifier}, of that org and partition,
 * {@code url}, an {@code https://} address, and {@code issuer}; every other member, the Platform Plane's
 * identifier, the Audit and Inventory Planes, the infrastructure's sources and the digest, is a Host's
 * and is ignored. A document that cannot be read again, or is refused, leaves the one held in force; one
 * that names another Authority Plane is another installation and is never followed: the one held stays,
 * nothing is sent toward the other, and a warning says why. A new address or issuer of the same
 * Authority Plane is followed at once.
 */
final class Platform {
    /** {@code platform.refresh}: how long a document read serves before it is read again. */
    static final Duration REFRESH = Duration.ofMinutes(5);
    static final String PATH = "/.well-known/permguard-platform";
    private static final int MAX_BYTES = 1 << 20;
    private static final System.Logger LOG = System.getLogger(Platform.class.getName());
    private static final ObjectMapper JSON =
            new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    /** What a client reads of the document: the partition, its Authority Plane, where it answers and the issuer of its tokens. */
    record Document(String org, String partition, Identifier authority, URI url, String issuer) {}

    private final URI endpoint;
    private final HttpClient client;
    private final Duration timeout;
    private final Duration refresh;
    private Document held;
    private long readAt;

    Platform(URI endpoint, X509TrustManager trust, Duration timeout) {
        this(endpoint, trust, timeout, REFRESH);
    }

    Platform(URI endpoint, X509TrustManager trust, Duration timeout, Duration refresh) {
        String path = endpoint.getRawPath();
        if (!"https".equals(endpoint.getScheme()) || endpoint.getHost() == null || !(path == null || path.isEmpty() || path.equals("/"))
                || endpoint.getRawQuery() != null || endpoint.getRawFragment() != null || endpoint.getRawUserInfo() != null) {
            throw Refusal.usage(notAnAddress(endpoint.toString()));
        }
        this.endpoint = endpoint;
        this.client = Tls.http(Tls.context(trust, null, new java.util.concurrent.atomic.AtomicBoolean()));
        this.timeout = timeout;
        this.refresh = refresh;
    }

    /** Why {@code endpoint} is not the Platform Plane's address, in the words of every Permguard SDK. */
    static String notAnAddress(String endpoint) {
        return "the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: not \""
                + endpoint + "\"";
    }

    /** The document held, read again once it is older than {@link #REFRESH}. */
    synchronized Document document() {
        long now = System.nanoTime();
        if (held != null && now - readAt < refresh.toNanos()) return held;
        Document read;
        try {
            read = read();
        } catch (Refusal refusal) {
            // A Platform Plane that cannot answer, or answers a document refused, leaves the one held in force.
            if (held == null) throw refusal;
            LOG.log(System.Logger.Level.WARNING, "the Platform Plane''s document could not be read again: the one "
                    + "held serves: {0}", refusal.getMessage());
            readAt = now;
            return held;
        }
        if (held != null && !held.authority().equals(read.authority())) {
            LOG.log(System.Logger.Level.WARNING, "the Platform Plane now names the Authority Plane {0}, not {1}: "
                    + "another installation, never followed", read.authority(), held.authority());
            readAt = now;
            return held;
        }
        held = read;
        readAt = now;
        return held;
    }

    private Document read() {
        var request = HttpRequest.newBuilder(endpoint.resolve(PATH))
                .timeout(timeout)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<byte[]> response;
        try {
            response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
        } catch (HttpTimeoutException exception) {
            throw Refusal.timeout("the Platform Plane", exception);
        } catch (IOException exception) {
            throw Refusal.connectFailed("the Platform Plane", exception);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("read the Platform Plane: interrupted", exception);
        }
        if (response.statusCode() != 200) {
            throw Refusal.malformed("the Platform Plane's document could not be read: it answered HTTP "
                    + response.statusCode(), null);
        }
        if (response.body().length > MAX_BYTES) throw malformed("larger than 1 MiB");
        return parse(response.body());
    }

    /**
     * The document of {@code body}, checked as a client checks it: version 1, its org and partition, the
     * Authority Plane's {@code identifier}, of that org and partition, its {@code url} an {@code https://}
     * address and its {@code issuer} named; every other member ignored.
     */
    static Document parse(byte[] body) {
        JsonNode document;
        try {
            document = JSON.readTree(body);
        } catch (IOException exception) {
            throw malformed("not JSON");
        }
        if (document == null || !document.isObject() || !document.path("version").isIntegralNumber()
                || document.path("version").asLong() != 1) {
            throw malformed("not of version 1");
        }
        String org = text(document.path("org"), "it names no org");
        String partition = text(document.path("partition"), "it names no partition");
        JsonNode authority = document.path("authority");
        if (!authority.isObject()) throw malformed("it names no Authority Plane");
        String named = text(authority.path("identifier"), "it names no Authority Plane's identifier");
        Identifier identifier;
        try {
            identifier = Identifier.parse(named);
        } catch (Refusal refusal) {
            throw malformed("`" + named + "` is not an identifier");
        }
        if (!identifier.kind().equals("authority-plane") || identifier.name() != null) {
            throw malformed(named + " is not the authority-plane");
        }
        if (!identifier.org().equals(org) || !identifier.partition().equals(partition)) {
            throw malformed(named + " is not of the document's org and partition, " + org + "/" + partition);
        }
        URI url;
        try {
            url = URI.create(authority.path("url").asText(""));
        } catch (IllegalArgumentException exception) {
            throw malformed("the Authority Plane's url is not https://");
        }
        if (!"https".equals(url.getScheme()) || url.getHost() == null) {
            throw malformed("the Authority Plane's url is not https://");
        }
        JsonNode issuer = authority.path("issuer");
        if (!issuer.isTextual() || issuer.asText().isEmpty()) throw malformed("the Authority Plane names no issuer");
        return new Document(org, partition, identifier, url, issuer.asText());
    }

    /** The non-empty string {@code node} holds, refused {@code why} otherwise. */
    private static String text(JsonNode node, String why) {
        if (!node.isTextual() || node.asText().isEmpty()) throw malformed(why);
        return node.asText();
    }

    private static Refusal malformed(String why) {
        return Refusal.malformed("the Platform Plane's document is refused: " + why, null);
    }
}
