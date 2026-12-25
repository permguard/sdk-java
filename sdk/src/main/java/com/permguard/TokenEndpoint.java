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
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.X509TrustManager;

/**
 * The token endpoint of the Authority Plane the Platform Plane names, {@code POST /authority/v1/token},
 * as the SDK gives it to a {@link Credential} in each {@link TokenRequest}: the two ways a credential
 * exchanges itself there for a token for the request's {@code resource}, bound as the request asks
 * ({@code req1-iam-community.md} Exchange a credential for a token).
 *
 * <table>
 *   <caption>Exchanges</caption>
 *   <tr><th>Exchange</th><th>Client authentication</th><th>Token</th></tr>
 *   <tr><td>{@link #exchangeCertificate()}</td><td>{@code tls_client_auth} (RFC 8705): the connection shows
 *       {@link Credential#certificate()}, {@code client_id} its Permguard ID or SPIFFE ID when it names one,
 *       none when its Identity Source's rules map it</td>
 *       <td>{@code cnf.x5t#S256} of the certificate, or {@code cnf.jkt} with a DPoP proof of
 *       {@link Credential#proofKey()}</td></tr>
 *   <tr><td>{@link #exchangeAssertion(String)}</td><td>{@code private_key_jwt} (RFC 7523): the JWT as a client
 *       assertion, with a DPoP proof of {@link Credential#proofKey()}</td><td>{@code cnf.jkt} of that key</td></tr>
 * </table>
 *
 * <p>A token is given back only when it is the one asked: an access token of the scheme asked, bound to
 * the key or the certificate asked and nothing else, for the {@code resource}, from the issuer the
 * Platform Plane publishes; any other is refused {@code unauthenticated}. A {@code use_dpop_nonce}
 * refusal is signed again with the nonce given, once. Nothing here prints a JWT or a token.
 */
public final class TokenEndpoint {
    static final String PATH = "/authority/v1/token";
    private static final String JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_BYTES = 1 << 20;

    private final Platform platform;
    private final X509TrustManager trust;
    private final Duration timeout;
    private final String resource;
    private final TokenRequest.Binding binding;
    private final Credential credential;
    private final AtomicReference<String> nonce;

    TokenEndpoint(Platform platform, X509TrustManager trust, Duration timeout, String resource,
            TokenRequest.Binding binding, Credential credential, AtomicReference<String> nonce) {
        this.platform = platform;
        this.trust = trust;
        this.timeout = timeout;
        this.resource = resource;
        this.binding = binding;
        this.credential = credential;
        this.nonce = nonce;
    }

    /** The token endpoint's URL at the Authority Plane {@code authority}: the URL its DPoP proofs name. */
    static String url(URI authority) {
        return authority.resolve(PATH).toString();
    }

    /**
     * A token for the certificate {@link Credential#certificate()} shows, over a connection that shows
     * it: bound to the certificate toward an mTLS listener, to {@link Credential#proofKey()} with a DPoP
     * proof toward a TLS one.
     */
    public Token exchangeCertificate() {
        Credential.Certificate shown = credential.certificate();
        if (shown == null) {
            throw Refusal.usage("a certificate is exchanged for a token by showing it, and the credential has none");
        }
        String clientId = shown.clientId();
        String form = "grant_type=client_credentials&resource=" + encode(resource)
                + (clientId == null ? "" : "&client_id=" + encode(clientId));
        return exchange(form, shown, "the certificate of " + shown.named() + ": it chains to no active Identity "
                + "Source its identity admits, is outside its dates, or is revoked");
    }

    /**
     * A token for {@code jwt}, a JWT of an {@code oidc} Identity Source, presented as a client assertion
     * with a DPoP proof of {@link Credential#proofKey()}, to which the token is bound: toward TLS
     * listeners only. A JWT is spent here: the next token takes a new one.
     */
    public Token exchangeAssertion(String jwt) {
        if (binding == TokenRequest.Binding.CERTIFICATE) {
            throw new Refusal("validation", Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED, "a JWT's token is bound with "
                    + "DPoP and reaches TLS listeners only: this listener asks for a certificate", null, null, null);
        }
        if (!JwtAssertion.compact(jwt)) {
            throw Refusal.usage("the JWT is not a compact JWS, three base64url parts");
        }
        String form = "grant_type=client_credentials&resource=" + encode(resource) + "&client_assertion_type="
                + encode(JWT_BEARER) + "&client_assertion=" + encode(jwt);
        return exchange(form, null, "the JWT: its issuer is no active `oidc` Identity Source its identity admits, "
                + "or it is outside its audience or dates, already used, or not signed by a key of its issuer; a JWT "
                + "is spent at the token endpoint, so replace it");
    }

    private Token exchange(String form, Credential.Certificate shown, String refused) {
        if (platform == null) {
            throw Refusal.usage("a credential that exchanges at the token endpoint needs the Platform Plane, where "
                    + "the Authority Plane is read: platformEndpoint or " + Client.PLATFORM_ENDPOINT);
        }
        Platform.Document document = platform.document();
        // Planes work together only inside one partition: no credential goes toward another installation.
        PermguardId destination = PermguardId.parse(resource);
        if (!destination.org().equals(document.org()) || !destination.partition().equals(document.partition())) {
            throw Refusal.usage("the resource " + resource + " is not of the Platform Plane's partition, "
                    + document.org() + "/" + document.partition() + ": its tokens would be asked of another installation");
        }
        ProofKey key = binding == TokenRequest.Binding.DPOP ? credential.proofKey() : null;
        if (binding == TokenRequest.Binding.DPOP && key == null) {
            throw Refusal.usage("a DPoP token is bound to the credential's proof key, and it has none");
        }
        String url = url(document.url());
        // A certificate goes to the token endpoint, which asks for one without requiring it.
        var client = Tls.http(Tls.context(trust, shown, new AtomicBoolean()));
        HttpResponse<byte[]> answer = send(client, url, form, key, nonce.get());
        if (key != null && answer.statusCode() == 400 && Refusal.USE_DPOP_NONCE.equals(error(answer.body()))) {
            String given = answer.headers().firstValue("DPoP-Nonce").orElse(null);
            if (given != null) {
                nonce.set(given);
                answer = send(client, url, form, key, given);
            }
        }
        answer.headers().firstValue("DPoP-Nonce").ifPresent(nonce::set);
        if (answer.statusCode() != 200) throw refusal(answer.statusCode(), answer.body(), refused);
        return check(answer.body(), key, shown, document);
    }

    private HttpResponse<byte[]> send(HttpClient client, String url, String form, ProofKey key, String nonce) {
        var request = HttpRequest.newBuilder(URI.create(url))
                .timeout(timeout)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(form));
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

    /** The token of an answer, given back only when it is the one asked. */
    private Token check(byte[] body, ProofKey key, Credential.Certificate shown, Platform.Document document) {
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
        Token.Type type = binding == TokenRequest.Binding.DPOP ? Token.Type.DPOP : Token.Type.BEARER;
        if (!type.scheme().equalsIgnoreCase(answer.path("token_type").asText(""))) {
            throw Refusal.unauthenticated("the token endpoint issued a " + answer.path("token_type").asText("")
                    + " token where a " + type.scheme() + " one was asked");
        }
        String member = type == Token.Type.DPOP ? "jkt" : "x5t#S256";
        String bound = type == Token.Type.DPOP ? key.jkt() : shown.x5t();
        JsonNode cnf = claims.get("cnf");
        if (cnf == null || cnf.size() != 1 || !bound.equals(cnf.path(member).asText(null))) {
            throw Refusal.unauthenticated("the token endpoint bound the token to another confirmation than the one asked");
        }
        if (!document.issuer().equals(claims.path("iss").asText(""))) {
            throw Refusal.unauthenticated("the token was issued by another issuer than " + document.issuer());
        }
        JsonNode aud = claims.path("aud");
        boolean forResource = aud.isTextual() ? aud.asText().equals(resource)
                : aud.isArray() && aud.size() == 1 && aud.get(0).asText("").equals(resource);
        if (!forResource) throw Refusal.unauthenticated("the token is not for " + resource);
        return new Token(token, type, Instant.now().plusSeconds(expiresIn), bound);
    }

    private static JsonNode decode(String part) {
        try {
            return JSON.readTree(Base64.getUrlDecoder().decode(part));
        } catch (IOException | IllegalArgumentException exception) {
            throw Refusal.unauthenticated("the token endpoint issued something other than an access token");
        }
    }

    /**
     * The refusal of the token endpoint: RFC 6749's error, or Permguard's envelope before it ran.
     * {@code invalid_client} never says which of its causes holds, so {@code refused} names them all.
     */
    private static Refusal refusal(int status, byte[] body, String refused) {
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
            message = "the Authority Plane did not accept " + refused;
        } else {
            message = description.isEmpty() ? "the Authority Plane issued no token"
                    : "the Authority Plane issued no token: " + printable(description);
        }
        // The token endpoint refuses a request with 400 and a credential with 401 or 403; any other
        // answer is an Authority Plane that could not answer, as a call that never reached it, and
        // the token held serves until it ends.
        String errorClass = switch (status) {
            case 400 -> "validation";
            case 401, 403 -> "authorization";
            default -> Refusal.UNAVAILABLE;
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

    @Override
    public String toString() {
        return "TokenEndpoint[" + resource + ", " + binding + "]";
    }
}
