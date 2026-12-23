// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.net.URI;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLContext;
import javax.net.ssl.X509TrustManager;

/**
 * A client's credential toward its one data plane: the connection it shows, and the token it sends on
 * every call, asked of the {@link Credential} for the {@code resource} the client is given, bound as the
 * listener's profile, learnt from the handshake, asks ({@code req1-iam-community.md} SDKs, Token
 * profiles, After the token).
 *
 * <table>
 *   <caption>Tokens</caption>
 *   <tr><th>Listener</th><th>Binding asked</th><th>Sent as</th></tr>
 *   <tr><td>TLS</td><td>{@code cnf.jkt} of the credential's proof key</td>
 *       <td>{@code authorization: DPoP} and a {@code dpop} proof of that key</td></tr>
 *   <tr><td>mTLS</td><td>{@code cnf.x5t#S256} of the certificate shown</td>
 *       <td>{@code authorization: Bearer}, the same certificate on the connection</td></tr>
 *   <tr><td>mTLS, a credential without a certificate</td><td>none</td>
 *       <td>refused {@code tls_client_certificate_required} before anything is sent</td></tr>
 * </table>
 *
 * <p>A token is held per binding, digest of the certificate shown and thumbprint it is bound to, while a
 * third of its lifetime is left, then asked again; it is sent only when it is of the scheme asked, bound
 * to the key or the certificate asked, and not expired, and never past the certificate's
 * {@code notAfter}, after which no new token is asked ({@code usage}). While the Authority Plane cannot
 * answer (a refusal of class {@code unavailable}) the one held serves until it ends; any other failure
 * drops it. A new certificate is a new connection and a new token. Nothing here prints or logs a token.
 */
final class Session {
    /** The TLS a connection to the data plane shows, the certificate it shows, and the profile its listener runs. */
    record Wire(SSLContext context, Tls.Showing keys, X509TrustManager trust, Tls.Listener listener,
            Credential.Certificate shown) {}

    /** A token held, and when it stops serving (seconds since the epoch). */
    private record Held(Token token, long endsAt, long ahead) {
        boolean serves(long now) { return endsAt > now + ahead; }
        boolean valid(long now) { return endsAt > now; }
    }

    private final String host;
    private final int port;
    private final String resource;
    private final Credential credential;
    private final X509TrustManager trust;
    private final X509TrustManager planeTrust;
    private final Platform platform;
    private final Duration timeout;
    private final AtomicReference<String> authorityNonce = new AtomicReference<>();
    /** By binding, the digest of the certificate shown and the thumbprint the token is bound to. */
    private final Map<String, Held> held = new HashMap<>();

    private Wire wire;

    Session(URI endpoint, int port, String resource, Credential credential, X509TrustManager trust,
            X509TrustManager planeTrust, Platform platform, Duration timeout) {
        this.host = endpoint.getHost();
        this.port = port;
        this.resource = resource;
        this.credential = credential;
        this.trust = trust;
        this.planeTrust = planeTrust;
        this.platform = platform;
        this.timeout = timeout;
    }

    /**
     * The connection's TLS as the credential holds now: a new certificate is a new context, its
     * listener's profile learnt again by a handshake, and no token held. A listener that asks for a
     * certificate the credential does not have is refused before anything is sent.
     */
    synchronized Wire wire() {
        Credential.Certificate shown = credential == null ? null : credential.certificate();
        if (wire == null || !(shown == null ? wire.shown() == null : shown.same(wire.shown()))) {
            var listener = credential == null ? Tls.Listener.TLS : Tls.probe(host, port, planeTrust, shown, timeout);
            if (listener == Tls.Listener.MTLS && shown == null) {
                throw new Refusal("validation", Refusal.TLS_CLIENT_CERTIFICATE_REQUIRED, host + ":" + port
                        + " asks for a client certificate, and this client's credential has none. Use a certificate ("
                        + Credential.CERT + ", " + Credential.KEY + ") or an SVID (" + Credential.SPIFFE_SOCKET
                        + "), or a listener without mutual TLS.", null, null, null);
            }
            wire = new Wire(Tls.context(planeTrust, shown, new AtomicBoolean()), Tls.keyManager(shown), planeTrust,
                    listener, shown);
            held.clear();
        }
        return wire;
    }

    /**
     * The headers a call of {@code method} to {@code htu} carries on {@code wire}: the token, and a
     * DPoP proof with the listener's {@code nonce} when the token is bound to a proof key.
     */
    synchronized Map<String, String> headers(Wire wire, String method, String htu, String nonce) {
        var headers = new LinkedHashMap<String, String>();
        if (credential == null) return headers;
        Token token = token(wire);
        headers.put("authorization", token.type().scheme() + " " + token.value());
        if (token.type() == Token.Type.DPOP) {
            headers.put("dpop", credential.proofKey().proof(method, htu, token.value(), nonce));
        }
        return headers;
    }

    /** Drops the tokens held: a listener refused one, and the next call asks another. */
    synchronized void forget() {
        held.clear();
    }

    private Token token(Wire wire) {
        long now = System.currentTimeMillis() / 1000;
        var binding = wire.listener() == Tls.Listener.MTLS ? TokenRequest.Binding.CERTIFICATE : TokenRequest.Binding.DPOP;
        Credential.Certificate shown = wire.shown();
        String bound = binding == TokenRequest.Binding.DPOP ? credential.proofKey().jkt() : shown.x5t();
        String key = binding + " " + (shown == null ? "" : shown.x5t()) + " " + bound;
        Held kept = held.get(key);
        if (kept != null && kept.serves(now)) return kept.token();
        try {
            if (shown != null && shown.notAfter() <= now) {
                throw Refusal.usage("the certificate of " + shown.named() + " expired at "
                        + java.time.Instant.ofEpochSecond(shown.notAfter())
                        + ": no new token is asked with it; renew the certificate");
            }
            var endpoint = new TokenEndpoint(platform, trust, timeout, resource, binding, credential, authorityNonce);
            Token token = credential.token(new TokenRequest(resource, binding, endpoint));
            long expiresAt = checked(token, binding, bound, now);
            long endsAt = shown == null ? expiresAt : Math.min(expiresAt, shown.notAfter());
            held.put(key, new Held(token, endsAt, (expiresAt - now) / 3));
            return token;
        } catch (RuntimeException failure) {
            // While the Authority Plane cannot answer, the token held serves until it ends; a refusal drops it.
            if (failure instanceof Refusal refusal && Refusal.UNAVAILABLE.equals(refusal.errorClass())
                    && kept != null && kept.valid(now)) {
                return kept.token();
            }
            held.remove(key);
            throw failure;
        }
    }

    /** When {@code token} expires, once it is checked to be bound as {@code binding} asks and not expired. */
    private long checked(Token token, TokenRequest.Binding binding, String bound, long now) {
        if (token == null) throw Refusal.unauthenticated("the credential gave no token");
        var type = binding == TokenRequest.Binding.DPOP ? Token.Type.DPOP : Token.Type.BEARER;
        if (token.type() != type) {
            throw Refusal.unauthenticated("the credential gave a " + token.type().scheme() + " token where a "
                    + type.scheme() + " one was asked");
        }
        if (!bound.equals(token.bound())) {
            throw Refusal.unauthenticated("the credential gave a token bound to another confirmation than the one asked");
        }
        long expiresAt = token.expiresAt().getEpochSecond();
        if (expiresAt <= now) throw Refusal.unauthenticated("the credential gave a token that has expired");
        return expiresAt;
    }
}
