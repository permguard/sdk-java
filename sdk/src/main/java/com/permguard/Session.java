// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.net.ssl.SSLContext;
import javax.net.ssl.X509TrustManager;

/**
 * A client's credential toward its one data plane: the connection it shows, and the access token it
 * sends on every call. The token is obtained at the Authority Plane the Platform Plane names, for the
 * {@code resource} the client is given, held while it serves and obtained again when a third of its
 * lifetime is left, always by presenting the credential again, never by sending a token anywhere.
 *
 * <table>
 *   <caption>Tokens</caption>
 *   <tr><th>Credential</th><th>Listener</th><th>Token</th><th>Sent as</th></tr>
 *   <tr><td>access key</td><td>TLS</td><td>a bearer, no {@code cnf}</td><td>{@code authorization: Bearer}</td></tr>
 *   <tr><td>access key</td><td>mTLS</td><td>none: refused {@code tls_client_certificate_required}</td><td></td></tr>
 *   <tr><td>certificate, SVID</td><td>TLS</td><td>{@code DPoP}, {@code cnf.jkt} of its key</td>
 *       <td>{@code authorization: DPoP} and a {@code dpop} proof</td></tr>
 *   <tr><td>certificate, SVID</td><td>mTLS</td><td>{@code cnf.x5t#S256} of the certificate</td>
 *       <td>{@code authorization: Bearer}, the same certificate on the connection</td></tr>
 *   <tr><td>a given token</td><td>TLS</td><td>as given, never renewed</td><td>{@code authorization: Bearer}</td></tr>
 * </table>
 *
 * <p>A token is held only when it is what was asked: an access token of the profile asked, bound as
 * asked, for the {@code resource} asked, from the issuer the Platform Plane publishes. None outlives
 * its attestation's {@code notAfter}; once that has passed no new token is asked, and the one held
 * serves until it ends, as it does while the Authority Plane cannot give another. A new certificate
 * or SVID is a new connection and a new token. Nothing here prints or logs a token or a secret.
 */
final class Session {
    static final String TOKEN_PATH = "/authority/v1/token";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_BYTES = 1 << 20;

    /** A token's profile: exactly one, never combined. */
    enum Profile { BEARER, DPOP, CERTIFICATE }

    /** The TLS a connection to the data plane shows, and the profile its listener runs. */
    record Wire(SSLContext context, Tls.Showing keys, X509TrustManager trust, Tls.Listener listener,
            Attestation attested) {}

    /** A token held, and when it stops serving (seconds since the epoch). */
    private record Held(String token, Profile profile, long expiresAt, long ahead) {
        boolean serves(long now) { return expiresAt > now + ahead; }
        boolean valid(long now) { return expiresAt > now; }
    }

    private final String host;
    private final int port;
    private final String resource;
    private final Credentials credentials;
    private final X509TrustManager trust;
    private final X509TrustManager planeTrust;
    private final Platform platform;
    private final Attestation.Source source;
    private final Duration timeout;

    private Wire wire;
    private Held held;
    private String accessKey;
    private String secretKey;
    private String keyStamp;
    /** The key an access key's tokens are bound to, once the Authority Plane asked for one. */
    private ProofKey bound;
    private String authorityNonce;

    Session(URI endpoint, int port, String resource, Credentials credentials, X509TrustManager trust,
            X509TrustManager planeTrust, Platform platform, Duration timeout) {
        this.host = endpoint.getHost();
        this.port = port;
        this.resource = resource;
        this.credentials = credentials;
        this.trust = trust;
        this.planeTrust = planeTrust;
        this.platform = platform;
        this.timeout = timeout;
        this.source = credentials == null ? null : switch (credentials.kind) {
            case CERTIFICATE -> new Attestation.FileSource(credentials.certFile, credentials.keyFile);
            case SPIFFE -> new WorkloadApi(credentials.socket, credentials.spiffeId, timeout);
            default -> null;
        };
    }

    /**
     * The connection's TLS as the credential holds now: a new certificate or SVID is a new context,
     * its listener's profile learnt again by a handshake, and no token held.
     */
    synchronized Wire wire() {
        if (source != null) {
            Attestation current = source.current();
            if (wire == null || !current.same(wire.attested())) {
                var keys = Tls.keyManager(current);
                var listener = Tls.probe(host, port, planeTrust, current, timeout);
                wire = new Wire(Tls.context(planeTrust, current, new AtomicBoolean()), keys, planeTrust, listener, current);
                held = null;
            }
            return wire;
        }
        if (wire == null) {
            var listener = Tls.Listener.TLS;
            if (credentials != null && credentials.kind == Credentials.Kind.ACCESS_KEY) {
                listener = Tls.probe(host, port, planeTrust, null, timeout);
                if (listener == Tls.Listener.MTLS) {
                    throw new Refusal("validation", Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED, host + ":" + port
                            + " asks for a client certificate, and this client signs in with an access key. Use a "
                            + "certificate (PERMGUARD_TLS_CERT_FILE, PERMGUARD_TLS_KEY_FILE) or a listener without "
                            + "mutual TLS.", null, null, null);
                }
            }
            wire = new Wire(Tls.context(planeTrust, null, new AtomicBoolean()), Tls.keyManager(null), planeTrust,
                    listener, null);
        }
        return wire;
    }

    /**
     * The headers a call of {@code method} to {@code htu} carries on {@code wire}: the token, and a
     * DPoP proof with the listener's {@code nonce} when the token is bound to a key on TLS.
     */
    synchronized Map<String, String> headers(Wire wire, String method, String htu, String nonce) {
        var headers = new LinkedHashMap<String, String>();
        if (credentials == null) return headers;
        if (credentials.kind == Credentials.Kind.TOKEN) {
            headers.put("authorization", "Bearer " + credentials.token);
            return headers;
        }
        Held token = token(wire);
        if (token.profile() == Profile.DPOP) {
            ProofKey key = wire.attested() != null ? wire.attested().proofKey : bound;
            headers.put("authorization", "DPoP " + token.token());
            headers.put("dpop", key.proof(method, htu, token.token(), nonce));
        } else {
            headers.put("authorization", "Bearer " + token.token());
        }
        return headers;
    }

    /** Drops the token held: a listener refused it, and the next call obtains another. */
    synchronized void forget() {
        held = null;
    }

    private Held token(Wire wire) {
        long now = System.currentTimeMillis() / 1000;
        if (credentials.kind == Credentials.Kind.ACCESS_KEY) readKeyFile();
        if (held != null && held.serves(now)) return held;
        Attestation attested = wire.attested();
        try {
            if (attested != null && attested.notAfter <= now) {
                throw Refusal.unauthenticated("the attestation of " + attested.clientId
                        + " has expired: no new token is asked with it");
            }
            held = obtain(wire, profile(wire), now);
        } catch (Refusal refusal) {
            // Renewed ahead: until it ends, the token held still serves.
            if (held != null && held.valid(now)) return held;
            throw refusal;
        }
        return held;
    }

    private Profile profile(Wire wire) {
        if (wire.attested() != null) return wire.listener() == Tls.Listener.MTLS ? Profile.CERTIFICATE : Profile.DPOP;
        return bound != null ? Profile.DPOP : Profile.BEARER;
    }

    /** The access key file, read again when it changes: another key drops the token held. */
    private void readKeyFile() {
        Path file = credentials.secretKeyFile;
        String stamp;
        try {
            var attributes = Files.readAttributes(file, java.nio.file.attribute.BasicFileAttributes.class);
            stamp = attributes.lastModifiedTime().toMillis() + ":" + attributes.size() + ":" + attributes.fileKey();
        } catch (IOException exception) {
            stamp = "unreadable";
        }
        if (stamp.equals(keyStamp) && secretKey != null) return;
        String text = new String(Secrets.read(file, "the secret key file"), StandardCharsets.UTF_8);
        String access = null;
        String secret = null;
        for (String line : text.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("access_key:")) access = trimmed.substring("access_key:".length()).trim();
            if (trimmed.startsWith("secret_key:")) secret = trimmed.substring("secret_key:".length()).trim();
        }
        if (access == null || !access.startsWith("pgak_") || secret == null || !secret.startsWith("pgsk_")) {
            throw Refusal.usage("the access key file " + file
                    + " holds no `access_key: pgak_…` and `secret_key: pgsk_…` lines");
        }
        if (!access.equals(accessKey) || !secret.equals(secretKey)) held = null;
        accessKey = access;
        secretKey = secret;
        keyStamp = stamp;
    }

    /** A new token of {@code profile}, checked to be what was asked. */
    private Held obtain(Wire wire, Profile profile, long now) {
        Platform.Document document = platform.document();
        Identifier destination = Identifier.parse(resource);
        if (!destination.org().equals(document.org()) || !destination.partition().equals(document.partition())) {
            throw Refusal.usage(resource + " is not of the partition the Platform Plane serves, "
                    + document.org() + "/" + document.partition());
        }
        Attestation attested = wire.attested();
        var form = new StringBuilder("grant_type=client_credentials&resource=").append(encode(resource));
        String basic = null;
        if (attested != null) {
            form.append("&client_id=").append(encode(attested.clientId));
        } else {
            basic = "Basic " + Base64.getEncoder().encodeToString(
                    (encode(accessKey) + ":" + encode(secretKey)).getBytes(StandardCharsets.UTF_8));
        }
        ProofKey key = profile == Profile.DPOP ? (attested != null ? attested.proofKey : bound) : null;
        String url = tokenUrl(document.url());
        // The certificate goes to the token endpoint, which asks for one without requiring it.
        var client = Tls.http(Tls.context(trust, attested, new AtomicBoolean()));
        HttpResponse<byte[]> answer = send(client, url, form.toString(), basic, key, authorityNonce);
        if (key != null && answer.statusCode() == 400 && Refusal.USE_DPOP_NONCE.equals(error(answer.body()))) {
            String nonce = answer.headers().firstValue("DPoP-Nonce").orElse(null);
            if (nonce != null) {
                authorityNonce = nonce;
                answer = send(client, url, form.toString(), basic, key, nonce);
            }
        }
        answer.headers().firstValue("DPoP-Nonce").ifPresent(nonce -> authorityNonce = nonce);
        if (answer.statusCode() != 200) {
            String error = error(answer.body());
            // An Authority Plane that binds every token, as under `regulated`, refuses an access
            // key's bearer ask: the client binds a key of its own and asks once more.
            if (profile == Profile.BEARER && Refusal.INVALID_DPOP_PROOF.equals(error)) {
                bound = ProofKey.generate();
                return obtain(wire, Profile.DPOP, now);
            }
            throw refusal(answer.statusCode(), answer.body(), attested);
        }
        return check(answer.body(), profile, key, attested, document, now);
    }

    /** The Authority Plane's token endpoint at {@code authority}: the URL a token request's DPoP proof names. */
    static String tokenUrl(URI authority) {
        return authority.resolve(TOKEN_PATH).toString();
    }

    private HttpResponse<byte[]> send(HttpClient client, String url, String form, String basic, ProofKey key,
            String nonce) {
        var request = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(form));
        if (basic != null) request.header("Authorization", basic);
        if (key != null) request.header("DPoP", key.proof("POST", url, null, nonce));
        try {
            var response = client.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
            if (response.body().length > MAX_BYTES) {
                throw Refusal.unauthenticated("the Authority Plane's answer is larger than 1 MiB");
            }
            return response;
        } catch (HttpTimeoutException exception) {
            throw Refusal.timeout("the Authority Plane", exception);
        } catch (IOException exception) {
            throw Refusal.connectFailed("the Authority Plane", exception);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("obtain a token: interrupted", exception);
        }
    }

    /** The token of an answer, held only when it is the one asked. */
    private Held check(byte[] body, Profile profile, ProofKey key, Attestation attested,
            Platform.Document document, long now) {
        JsonNode answer;
        try {
            answer = JSON.readTree(body);
        } catch (IOException exception) {
            throw Refusal.malformed("the Authority Plane's token answer does not read", exception);
        }
        String token = answer.path("access_token").asText("");
        long expiresIn = answer.path("expires_in").asLong(0);
        if (token.isEmpty() || expiresIn <= 0) {
            throw Refusal.malformed("the Authority Plane's token answer holds no access token and lifetime", null);
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || !token.chars().allMatch(c -> c > 0x20 && c < 0x7f)) {
            throw Refusal.unauthenticated("the token endpoint issued something other than an access token");
        }
        JsonNode header = decode(parts[0]);
        JsonNode claims = decode(parts[1]);
        if (!"at+jwt".equalsIgnoreCase(header.path("typ").asText(""))) {
            throw Refusal.unauthenticated("the token endpoint issued something other than an access token");
        }
        String expected = profile == Profile.DPOP ? "DPoP" : "Bearer";
        if (!expected.equalsIgnoreCase(answer.path("token_type").asText(""))) {
            throw Refusal.unauthenticated("the token endpoint issued a " + answer.path("token_type").asText("")
                    + " token where a " + expected + " one was asked");
        }
        JsonNode cnf = claims.get("cnf");
        boolean boundAsAsked = switch (profile) {
            case DPOP -> cnf != null && cnf.size() == 1 && key.jkt().equals(cnf.path("jkt").asText(null));
            case CERTIFICATE -> cnf != null && cnf.size() == 1 && attested.x5t.equals(cnf.path("x5t#S256").asText(null));
            case BEARER -> cnf == null;
        };
        if (!boundAsAsked) {
            throw Refusal.unauthenticated("the token endpoint bound the token to another confirmation than the one asked");
        }
        if (!document.issuer().equals(claims.path("iss").asText(""))) {
            throw Refusal.unauthenticated("the token was issued by another issuer than " + document.issuer());
        }
        JsonNode aud = claims.path("aud");
        boolean forResource = aud.isTextual() ? aud.asText().equals(resource)
                : aud.isArray() && aud.size() == 1 && aud.get(0).asText("").equals(resource);
        if (!forResource) throw Refusal.unauthenticated("the token is not for " + resource);
        long ends = attested == null ? Long.MAX_VALUE : attested.notAfter;
        return new Held(token, profile, Math.min(now + expiresIn, ends), expiresIn / 3);
    }

    private static JsonNode decode(String part) {
        try {
            return JSON.readTree(Base64.getUrlDecoder().decode(part));
        } catch (IOException | IllegalArgumentException exception) {
            throw Refusal.unauthenticated("the token endpoint issued something other than an access token");
        }
    }

    /** The refusal of the token endpoint: RFC 6749's error, or Permguard's envelope before it ran. */
    private static Refusal refusal(int status, byte[] body, Attestation attested) {
        JsonNode parsed;
        try {
            parsed = JSON.readTree(body);
        } catch (IOException exception) {
            parsed = null;
        }
        String error = error(body);
        if (error == null) error = "http_" + status;
        String description = parsed == null ? "" : parsed.path("error_description").asText(parsed.path("message").asText(""));
        String message;
        if (error.equals("invalid_client")) {
            message = attested != null
                    ? "the Authority Plane did not accept the attestation of " + attested.clientId + ": the certificate "
                    + "does not chain to the one active authority of its identifier's longest prefix, is outside its "
                    + "dates, or is revoked"
                    : "the Authority Plane did not accept the access key: its secret key does not match, the key is "
                    + "unknown, expired or deleted, or its account is suspended";
        } else {
            message = description.isEmpty() ? "the Authority Plane issued no token"
                    : "the Authority Plane issued no token: " + printable(description);
        }
        String errorClass = switch (status) {
            case 400 -> "validation";
            case 401, 403 -> "authorization";
            case 429, 503 -> "unavailable";
            default -> "internal";
        };
        return new Refusal(errorClass, error, message, status, null, null);
    }

    /** The OAuth {@code error}, or the envelope's {@code code}, of a refusal's body. */
    private static String error(byte[] body) {
        try {
            JsonNode parsed = JSON.readTree(body);
            if (parsed == null) return null;
            String error = parsed.path("error").asText(parsed.path("code").asText(""));
            return error.isEmpty() ? null : printable(error);
        } catch (IOException exception) {
            return null;
        }
    }

    private static String printable(String text) {
        return text.codePoints().filter(c -> !Character.isISOControl(c)).limit(256)
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append).toString();
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
